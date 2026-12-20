//! #1028: live tasks added from the Dashboard's "New live task" dialog, as
//! in Burp: a live audit or a live passive crawl over the traffic of the
//! chosen tools (Proxy, Repeater, Intruder), limited to every URL, the
//! suite scope or custom URL prefixes, optionally taking each location
//! once. They run beside the two built-in tasks ("Live passive crawl from
//! Proxy" and "Live audit from Proxy"). The list lives in a tool-state
//! slot, so `Shared` gains no field (ADR 0002).
use std::collections::HashSet;

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum LiveKind {
    Audit,
    PassiveCrawl,
}

/// Which URLs a live task takes.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum LiveUrlScope {
    Everything,
    Suite,
    /// URL prefixes ("https://host/path"); a blank line takes nothing.
    Custom(Vec<String>),
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LiveTask {
    pub id: u64,
    pub kind: LiveKind,
    pub proxy: bool,
    pub repeater: bool,
    pub intruder: bool,
    pub url_scope: LiveUrlScope,
    /// Burp's "Ignore duplicate items based on URL and parameter names":
    /// each location is taken once.
    pub skip_duplicates: bool,
    #[serde(default)]
    pub paused: bool,
    /// The locations a duplicate-skipping task has taken, as saved in the
    /// project (#1028 review); empty in the live list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taken: Vec<String>,
    /// A live passive crawl's `crawler.live_passive_crawl` settings.
    #[serde(default)]
    pub crawl: LiveCrawlOptions,
}

/// Burp's `crawler.live_passive_crawl` (LivePassiveCrawlDefaults.json):
/// what a live passive crawl adds to the site map. A link is added when
/// links are on and it is in suite scope (`add_urls_in_scope`), on the
/// item's host (`add_same_domain`), or any URL at all (`add_all_urls`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct LiveCrawlOptions {
    pub add_item_itself: bool,
    pub add_links: bool,
    pub add_urls_in_scope: bool,
    pub add_same_domain: bool,
    pub add_all_urls: bool,
    /// Add the submissions of the response's GET forms (off by default, as
    /// in Burp): the action with the fields' page values as the query. A
    /// form's bare action is a link already. They pass the same domain and
    /// scope filter as links.
    pub add_form_submissions: bool,
}

impl Default for LiveCrawlOptions {
    fn default() -> Self {
        LiveCrawlOptions {
            add_item_itself: true,
            add_links: true,
            add_urls_in_scope: true,
            add_same_domain: true,
            add_all_urls: false,
            add_form_submissions: false,
        }
    }
}

impl LiveCrawlOptions {
    /// Burp's `crawler.live_passive_crawl` object over `self`.
    pub fn from_tree(mut self, v: &serde_json::Value) -> Self {
        let flag = |k: &str| v.get(k).and_then(serde_json::Value::as_bool);
        for (k, slot) in [
            ("add_item_itself", &mut self.add_item_itself),
            ("add_links", &mut self.add_links),
            ("add_urls_in_scope", &mut self.add_urls_in_scope),
            ("add_same_domain", &mut self.add_same_domain),
            ("add_all_urls", &mut self.add_all_urls),
            ("add_form_submissions", &mut self.add_form_submissions),
        ] {
            if let Some(b) = flag(k) {
                *slot = b;
            }
        }
        self
    }

    /// Whether a link to `url` (on `host`, the item's host being
    /// `item_host`) is added.
    pub fn adds_link(
        self,
        url: &str,
        host: &str,
        item_host: &str,
        in_scope: impl Fn(&str) -> bool,
    ) -> bool {
        self.add_links && self.wanted(url, host, item_host, in_scope)
    }

    /// Whether a form target at `url` is added.
    pub fn adds_form(
        self,
        url: &str,
        host: &str,
        item_host: &str,
        in_scope: impl Fn(&str) -> bool,
    ) -> bool {
        self.add_form_submissions && self.wanted(url, host, item_host, in_scope)
    }

    fn wanted(
        self,
        url: &str,
        host: &str,
        item_host: &str,
        in_scope: impl Fn(&str) -> bool,
    ) -> bool {
        self.add_all_urls
            || (self.add_same_domain && host.eq_ignore_ascii_case(item_host))
            || (self.add_urls_in_scope && in_scope(url))
    }
}

/// The URL scope a `crawler.live_passive_crawl` object gives a live task:
/// `scope_type` "suite" is suite scope; "custom" is the enabled include
/// prefixes of `custom_scope` (simple mode). None when the object names no
/// scope, or one a live task cannot hold (advanced mode, exclusions).
pub fn live_crawl_scope(v: &serde_json::Value) -> Option<LiveUrlScope> {
    match v.get("scope_type")?.as_str()? {
        "suite" => Some(LiveUrlScope::Suite),
        "custom" => {
            let custom = v.get("custom_scope")?;
            let advanced = custom
                .get("advanced_mode")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let excludes = custom
                .get("exclude")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|e| !e.is_empty());
            if advanced || excludes {
                return None;
            }
            let prefixes = custom
                .get("include")?
                .as_array()?
                .iter()
                .filter(|e| e.get("enabled").and_then(serde_json::Value::as_bool) != Some(false))
                .filter_map(|e| e.get("prefix").and_then(serde_json::Value::as_str))
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_string)
                .collect();
            Some(LiveUrlScope::Custom(prefixes))
        }
        _ => None,
    }
}

/// The submissions of the GET forms in `resp`, the page at `page_url`, as
/// (origin, host, path): the action with the fields' page values as the
/// query. (A form's bare action is already one of the page's links.)
pub fn form_targets(page_url: &str, resp: &[u8]) -> Vec<(String, String, String)> {
    let parts = util::parse_http(resp);
    let ct = util::get_header(&parts.headers, "Content-Type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !ct.contains("html") {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&resp[parts.head_len.min(resp.len())..]);
    let low = text.to_ascii_lowercase();
    let enc = |s: &str| -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    (b as char).to_string()
                }
                b' ' => "+".into(),
                _ => format!("%{b:02X}"),
            })
            .collect()
    };
    let mut out = Vec::new();
    for f in webprobe_support::html_forms::forms(&text, &low) {
        let abs = webprobe_support::html_forms::resolve_action(page_url, &f.action);
        let abs = abs.split('#').next().unwrap_or("").to_string();
        let Some(bits) = url_bits(&abs) else { continue };
        let default = if bits.scheme == "https" { 443 } else { 80 };
        let origin = if bits.port == default {
            format!("{}://{}", bits.scheme, bits.host)
        } else {
            format!("{}://{}:{}", bits.scheme, bits.host, bits.port)
        };
        if f.method_post || f.fields.is_empty() {
            continue;
        }
        let query: Vec<String> = f
            .fields
            .iter()
            .zip(&f.values)
            .map(|(n, v)| format!("{}={}", enc(n), enc(v.as_deref().unwrap_or(""))))
            .collect();
        let path = format!(
            "{}?{}",
            bits.path.split('?').next().unwrap_or("/"),
            query.join("&")
        );
        let t = (origin, bits.host.to_string(), path);
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

/// Links in `resp` to other origins, as (origin, path): absolute http(s)
/// and scheme-relative ones, from HTML documents and redirects.
pub fn other_origin_links(origin: &str, https: bool, resp: &[u8]) -> Vec<(String, String)> {
    let ct = util::get_header(&util::parse_http(resp).headers, "Content-Type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let targets = if ct.contains("html") {
        webprobe_crawl::crawl::link_targets(resp)
    } else {
        webprobe_crawl::crawl::redirect_targets(resp)
    };
    let mut out = Vec::new();
    for l in targets {
        let l = l.split('#').next().unwrap_or("").trim();
        let abs = if let Some(rest) = l.strip_prefix("//") {
            format!("{}://{rest}", if https { "https" } else { "http" })
        } else {
            l.to_string()
        };
        let Some(bits) = url_bits(&abs) else { continue };
        if bits
            .path
            .chars()
            .any(|c| c.is_whitespace() || "`{}<>\"'\\".contains(c))
        {
            continue;
        }
        let default = if bits.scheme == "https" { 443 } else { 80 };
        let o = if bits.port == default {
            format!("{}://{}", bits.scheme, bits.host)
        } else {
            format!("{}://{}:{}", bits.scheme, bits.host, bits.port)
        };
        if o.eq_ignore_ascii_case(origin) {
            continue;
        }
        let path = bits.path.to_string();
        if !out.contains(&(o.clone(), path.clone())) {
            out.push((o, path));
        }
    }
    out
}

/// Locations a duplicate-skipping task remembers; past this, new locations
/// are taken without being remembered, so memory stays bounded.
pub const SEEN_MAX: usize = 20_000;

/// One URL's parts for prefix matching: scheme, host (lower case), port
/// (the scheme's default when absent) and path with query.
struct UrlBits<'a> {
    scheme: String,
    host: String,
    port: u16,
    path: &'a str,
}

fn url_bits(url: &str) -> Option<UrlBits<'_>> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, tail) = v6.split_once(']')?;
        (h, tail.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    let port = match port {
        Some(p) => p.parse().ok()?,
        None => default,
    };
    if host.is_empty() {
        return None;
    }
    Some(UrlBits {
        scheme,
        host: host.to_ascii_lowercase(),
        port,
        path: if path.is_empty() { "/" } else { path },
    })
}

/// Whether `url` lies under the custom-scope `prefix`: same scheme, host
/// and port, and the path under the prefix's path at a segment boundary, so
/// `https://example.com` does not take `https://example.com.other.test`
/// and `/api` does not take `/apiary` (#1028 review).
pub(crate) fn url_under(url: &str, prefix: &str) -> bool {
    let (Some(u), Some(p)) = (url_bits(url), url_bits(prefix)) else {
        return false;
    };
    if u.scheme != p.scheme || u.host != p.host || u.port != p.port {
        return false;
    }
    let pp = p.path;
    pp == "/"
        || (pp.ends_with('/') && u.path.starts_with(pp))
        || u.path == pp
        || u.path
            .strip_prefix(pp)
            .is_some_and(|rest| rest.starts_with(['/', '?', '#']))
}

impl LiveTask {
    /// Whether this task takes an exchange of `tool` for `url`.
    pub fn accepts(&self, tool: &str, url: &str, in_scope: bool) -> bool {
        if self.paused {
            return false;
        }
        let tool_on = match tool {
            "Proxy" => self.proxy,
            "Repeater" => self.repeater,
            "Intruder" => self.intruder,
            _ => false,
        };
        tool_on
            && match &self.url_scope {
                LiveUrlScope::Everything => true,
                LiveUrlScope::Suite => in_scope,
                LiveUrlScope::Custom(prefixes) => prefixes
                    .iter()
                    .map(|p| p.trim())
                    .any(|p| !p.is_empty() && url_under(url, p)),
            }
    }

    /// The Dashboard card title, Burp's shape: "Live audit from Proxy and
    /// Repeater (suite scope)".
    pub fn title(&self) -> String {
        let kind = match self.kind {
            LiveKind::Audit => "Live audit",
            LiveKind::PassiveCrawl => "Live passive crawl",
        };
        let tools: Vec<&str> = [
            (self.proxy, "Proxy"),
            (self.repeater, "Repeater"),
            (self.intruder, "Intruder"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect();
        let tools = match tools.as_slice() {
            [] => "no tools".to_string(),
            [one] => (*one).to_string(),
            [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
        };
        let scope = match &self.url_scope {
            LiveUrlScope::Everything => "all traffic",
            LiveUrlScope::Suite => "suite scope",
            LiveUrlScope::Custom(_) => "custom scope",
        };
        format!("{kind} from {tools} ({scope})")
    }
}

#[derive(Default)]
struct Inner {
    tasks: Vec<LiveTask>,
    next_id: u64,
    /// Locations each duplicate-skipping task has taken.
    seen: HashMap<u64, HashSet<String>>,
}

/// The task list, and a lock that keeps the passive checks run on a tool's
/// own thread (no live-audit worker) one at a time.
#[derive(Clone, Default)]
pub struct LiveTasks(Arc<Mutex<Inner>>, Arc<Mutex<()>>);

/// The engine's added live tasks.
pub fn live_tasks(shared: &Shared) -> LiveTasks {
    shared.tool_state.get_or_insert()
}

impl LiveTasks {
    /// Add a task; its id is set here and returned.
    pub fn add(&self, mut task: LiveTask) -> u64 {
        let mut g = self.0.lock();
        g.next_id += 1;
        task.id = g.next_id;
        g.tasks.push(task);
        g.next_id
    }

    pub fn list(&self) -> Vec<LiveTask> {
        self.0.lock().tasks.clone()
    }

    pub fn is_empty(&self) -> bool {
        self.0.lock().tasks.is_empty()
    }

    pub fn remove(&self, id: u64) {
        let mut g = self.0.lock();
        g.tasks.retain(|t| t.id != id);
        g.seen.remove(&id);
    }

    pub fn set_paused(&self, id: u64, paused: bool) {
        if let Some(t) = self.0.lock().tasks.iter_mut().find(|t| t.id == id) {
            t.paused = paused;
        }
    }

    /// Replace every task (project load). Ids are made unique (a repeated
    /// or zero id gets a new one) and continue after the largest; each
    /// task's saved locations come back as its duplicate memory.
    pub fn replace_all(&self, tasks: Vec<LiveTask>) {
        let mut g = self.0.lock();
        g.next_id = tasks.iter().map(|t| t.id).max().unwrap_or(0);
        g.seen.clear();
        g.tasks.clear();
        let mut used = HashSet::new();
        for mut t in tasks {
            if t.id == 0 || !used.insert(t.id) {
                g.next_id += 1;
                t.id = g.next_id;
                used.insert(t.id);
            }
            let taken: HashSet<String> = std::mem::take(&mut t.taken)
                .into_iter()
                .take(SEEN_MAX)
                .collect();
            if !taken.is_empty() {
                g.seen.insert(t.id, taken);
            }
            g.tasks.push(t);
        }
    }

    /// The tasks as the project saves them: with each one's taken
    /// locations.
    pub fn save_list(&self) -> Vec<LiveTask> {
        let g = self.0.lock();
        g.tasks
            .iter()
            .map(|t| {
                let mut t = t.clone();
                if let Some(seen) = g.seen.get(&t.id) {
                    t.taken = seen.iter().cloned().collect();
                    t.taken.sort_unstable();
                }
                t
            })
            .collect()
    }

    /// Whether any task of `kind` takes this exchange. A task skipping
    /// duplicates takes `location` once.
    pub fn take(
        &self,
        kind: LiveKind,
        tool: &str,
        url: &str,
        in_scope: bool,
        location: &str,
    ) -> bool {
        self.taking(kind, tool, url, in_scope, location).is_some()
    }

    /// [`LiveTasks::take`], with the crawl settings of each task that took
    /// it. They are kept apart: an entry is added only when one task allows
    /// both its kind and its destination (#1474).
    pub fn taking(
        &self,
        kind: LiveKind,
        tool: &str,
        url: &str,
        in_scope: bool,
        location: &str,
    ) -> Option<TakenCrawl> {
        let mut g = self.0.lock();
        let Inner { tasks, seen, .. } = &mut *g;
        let mut taken: Vec<LiveCrawlOptions> = Vec::new();
        for t in tasks.iter().filter(|t| t.kind == kind) {
            if !t.accepts(tool, url, in_scope) {
                continue;
            }
            if t.skip_duplicates {
                let set = seen.entry(t.id).or_default();
                if set.contains(location) {
                    continue;
                }
                if set.len() < SEEN_MAX {
                    set.insert(location.to_string());
                }
            }
            taken.push(t.crawl);
        }
        (!taken.is_empty()).then_some(TakenCrawl(taken))
    }
}

/// The crawl settings of the tasks that took one exchange, one a task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TakenCrawl(Vec<LiveCrawlOptions>);

impl TakenCrawl {
    /// Some task adds the item itself.
    pub fn adds_item_itself(&self) -> bool {
        self.0.iter().any(|t| t.add_item_itself)
    }

    /// Some task adds links beyond the item's own origin.
    pub fn reads_other_origins(&self) -> bool {
        self.0
            .iter()
            .any(|t| t.add_links && (t.add_all_urls || t.add_same_domain || t.add_urls_in_scope))
    }

    /// Some task adds form targets.
    pub fn reads_forms(&self) -> bool {
        self.0.iter().any(|t| t.add_form_submissions)
    }

    /// One task adds links and allows this destination.
    pub fn adds_link(
        &self,
        url: &str,
        host: &str,
        item_host: &str,
        in_scope: impl Fn(&str) -> bool,
    ) -> bool {
        self.0
            .iter()
            .any(|t| t.adds_link(url, host, item_host, &in_scope))
    }

    /// One task adds form targets and allows this destination.
    pub fn adds_form(
        &self,
        url: &str,
        host: &str,
        item_host: &str,
        in_scope: impl Fn(&str) -> bool,
    ) -> bool {
        self.0
            .iter()
            .any(|t| t.adds_form(url, host, item_host, &in_scope))
    }
}

/// Burp's duplicate key: scheme, method, host, port, path and the
/// parameter names, from the query and a form body.
fn location_key(e: &HistEntry) -> String {
    let (path, query) = e.path.split_once('?').unwrap_or((&e.path, ""));
    let mut names: Vec<String> = query
        .split('&')
        .filter_map(|p| p.split('=').next())
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .collect();
    let parts = util::parse_http(&e.req_raw);
    let form = util::get_header(&parts.headers, "Content-Type").is_some_and(|ct| {
        ct.to_ascii_lowercase()
            .starts_with("application/x-www-form-urlencoded")
    });
    if form {
        let body = String::from_utf8_lossy(e.req_raw.get(parts.head_len..).unwrap_or_default());
        names.extend(
            body.split('&')
                .filter_map(|p| p.split('=').next())
                .filter(|n| !n.is_empty())
                .map(|n| format!("body:{n}")),
        );
    }
    names.sort_unstable();
    let scheme = if e.https { "https" } else { "http" };
    format!(
        "{scheme} {} {}:{}{path}?{}",
        e.method,
        e.host,
        e.port,
        names.join("&")
    )
}

/// Run the added live tasks over one exchange of `tool`, sent under
/// `ctx`: a passive crawl adds the item itself (a tool's own send) and the
/// response's links, an audit runs the passive checks on the live-audit
/// worker, in order. Nothing runs while task execution is paused, or for an
/// exchange without a response (it would only use up a location).
pub fn observe(shared: &Shared, tool: &str, e: &HistEntry, ctx: &SendContext) {
    let tasks = live_tasks(shared);
    if tasks.is_empty()
        || e.path == "/favicon.ico"
        || !shared.scan_cfg.enabled.load(Ordering::SeqCst)
    {
        return;
    }
    let (Some(resp), Some(hooks)) = (&e.resp_raw, scan_hooks()) else {
        return;
    };
    let origin = history_host(e);
    let url = origin.clone() + &e.path;
    // Suite scope with no include rule takes nothing (#1122: no enabled
    // include rule means nothing is in scope).
    let within = {
        let scope = shared.scope.lock();
        scope.has_includes() && scope.in_scope(&url)
    };
    let loc = location_key(e);
    if let Some(opts) = tasks.taking(LiveKind::PassiveCrawl, tool, &url, within, &loc) {
        if tool != "Proxy" && opts.adds_item_itself() {
            // Proxy items are already in history, which the site map shows.
            let mut item = e.clone();
            item.id = shared.ids.next_id.fetch_add(1, Ordering::SeqCst);
            item.ts = util::now_secs();
            // F-26 (#1317): the copy is a new item and gets its own
            // identity; keeping the source's uuid would put two items
            // under one identity (design D1).
            #[cfg(feature = "f26")]
            {
                item.item_uuid = Some(webprobe_support::ids::new_item_uuid());
            }
            shared.crawl.items.push(item);
        }
        let in_scope = |u: &str| {
            let scope = shared.scope.lock();
            scope.has_includes() && scope.in_scope(u)
        };
        let mut found: Vec<(String, String, String)> = hooks
            .crawl_links(&origin, &e.path, resp)
            .into_iter()
            .map(|p| (origin.clone(), e.host.clone(), p))
            .collect();
        if opts.reads_other_origins() {
            for (o, p) in other_origin_links(&origin, e.https, resp) {
                let host = url_bits(&o).map(|b| b.host).unwrap_or_default();
                found.push((o, host, p));
            }
        }
        let forms = if opts.reads_forms() {
            form_targets(&url, resp)
        } else {
            Vec::new()
        };
        let mut links = shared.crawl.links.lock();
        for (o, host, path) in found {
            if opts.adds_link(&format!("{o}{path}"), &host, &e.host, in_scope) {
                links.insert((o, path));
            }
        }
        for (o, host, path) in forms {
            if opts.adds_form(&format!("{o}{path}"), &host, &e.host, in_scope) {
                links.insert((o, path));
            }
        }
    }
    if tasks.take(LiveKind::Audit, tool, &url, within, &loc)
        && !live_audit(shared).enqueue_wait(e, ctx.clone())
    {
        // No worker: run here, one at a time across the tools' threads.
        let _one = tasks.1.lock();
        let issues = hooks.passive_check_live(shared, e);
        hooks.add_passive_issues(shared, issues);
    }
}

/// [`observe`] for a tool's own send (Repeater, Intruder), which has no
/// history row: the exchange as one.
#[expect(
    clippy::too_many_arguments,
    reason = "one send's inputs, passed straight on from log_tool_exchange"
)]
pub fn observe_exchange(
    shared: &Shared,
    ctx: &SendContext,
    tool: &str,
    host: &str,
    port: u16,
    https: bool,
    request: &[u8],
    response: &[u8],
) {
    if live_tasks(shared).is_empty() {
        return;
    }
    let parts = util::parse_http(request);
    let e = HistEntry {
        method: parts.method.clone(),
        host: host.to_string(),
        port,
        https,
        path: parts.path.clone(),
        req_raw: request.to_vec().into(),
        resp_raw: Some(response.to_vec().into()),
        ..Default::default()
    };
    observe(shared, tool, &e, ctx);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(kind: LiveKind, scope: LiveUrlScope) -> LiveTask {
        LiveTask {
            id: 0,
            kind,
            proxy: false,
            repeater: true,
            intruder: false,
            url_scope: scope,
            skip_duplicates: false,
            paused: false,
            taken: Vec::new(),
            crawl: LiveCrawlOptions::default(),
        }
    }

    /// #1028: a task takes only its tools and its URL scope.
    #[test]
    fn a_live_task_takes_its_tools_and_urls() {
        let t = task(LiveKind::Audit, LiveUrlScope::Suite);
        assert!(t.accepts("Repeater", "https://a.test/", true));
        assert!(
            !t.accepts("Repeater", "https://a.test/", false),
            "outside suite scope"
        );
        assert!(
            !t.accepts("Proxy", "https://a.test/", true),
            "tool not chosen"
        );
        let c = task(
            LiveKind::Audit,
            LiveUrlScope::Custom(vec![" https://a.test/api".into(), "".into()]),
        );
        assert!(c.accepts("Repeater", "https://a.test/api/x", false));
        assert!(!c.accepts("Repeater", "https://a.test/other", true));
        let mut p = task(LiveKind::Audit, LiveUrlScope::Everything);
        p.paused = true;
        assert!(!p.accepts("Repeater", "https://a.test/", true));
        assert_eq!(
            LiveTask {
                proxy: true,
                intruder: true,
                ..t
            }
            .title(),
            "Live audit from Proxy, Repeater and Intruder (suite scope)"
        );
    }

    /// #1028: "ignore duplicates" takes each location once, per task.
    #[test]
    fn duplicate_skipping_takes_a_location_once() {
        let tasks = LiveTasks::default();
        let mut t = task(LiveKind::Audit, LiveUrlScope::Everything);
        t.skip_duplicates = true;
        tasks.add(t);
        let loc = "GET a:443/x?id";
        assert!(tasks.take(LiveKind::Audit, "Repeater", "https://a/x", true, loc));
        assert!(!tasks.take(LiveKind::Audit, "Repeater", "https://a/x", true, loc));
        assert!(tasks.take(
            LiveKind::Audit,
            "Repeater",
            "https://a/y",
            true,
            "GET a:443/y?"
        ));
        assert!(!tasks.take(LiveKind::PassiveCrawl, "Repeater", "https://a/z", true, "z"));
        let e = HistEntry {
            method: "GET".into(),
            host: "a".into(),
            port: 443,
            path: "/x?b=1&a=2".into(),
            ..Default::default()
        };
        assert_eq!(location_key(&e), "http GET a:443/x?a&b");
    }

    /// #1028 end to end: a Repeater send, through the one hook every tool
    /// send passes (`log_tool_exchange`), feeds a live passive crawl task
    /// that takes Repeater traffic; with no such task nothing is added.
    #[test]
    fn a_repeater_send_feeds_a_live_crawl_task() {
        crate::scan::register_scan_hooks();
        let shared = Shared::in_memory();
        shared.scan_cfg.enabled.store(true, Ordering::SeqCst);
        let req = b"GET /start HTTP/1.1\r\nHost: lab.test\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href=\"/next\">n</a>";
        let up = Upstream {
            resp: Some(resp.to_vec()),
            error: None,
            protocol: Default::default(),
            timing: None,
            handled: None,
            reusable: false,
        };
        let send = |shared: &Shared| {
            let _tool = tool_scope("Repeater");
            let ctx = SendContext::capture();
            log_tool_exchange(shared, &ctx, "lab.test", 80, false, req, &up);
        };
        send(&shared);
        assert!(shared.crawl.links.lock().is_empty(), "no live task yet");
        live_tasks(&shared).add(LiveTask {
            kind: LiveKind::PassiveCrawl,
            ..task(LiveKind::PassiveCrawl, LiveUrlScope::Everything)
        });
        send(&shared);
        {
            let links = shared.crawl.links.lock();
            assert!(links.iter().any(|(_, p)| p == "/next"), "{links:?}");
        }
        // #1028 review: the Repeater exchange is a site map item too.
        assert!(
            shared
                .crawl
                .items
                .snapshot()
                .iter()
                .any(|e| e.path == "/start")
        );
        // Paused task execution runs nothing.
        shared.crawl.links.lock().clear();
        shared.scan_cfg.enabled.store(false, Ordering::SeqCst);
        send(&shared);
        assert!(shared.crawl.links.lock().is_empty(), "paused");
    }

    /// `crawler.live_passive_crawl`: what a live passive crawl adds
    /// follows its settings (Burp's defaults: the item, and links on the
    /// same domain or in suite scope; not other domains).
    #[test]
    fn live_crawl_settings_choose_what_is_added() {
        crate::scan::register_scan_hooks();
        let run = |crawl: LiveCrawlOptions| {
            let shared = Shared::in_memory();
            shared.scan_cfg.enabled.store(true, Ordering::SeqCst);
            live_tasks(&shared).add(LiveTask {
                crawl,
                ..task(LiveKind::PassiveCrawl, LiveUrlScope::Everything)
            });
            let ctx = SendContext::capture();
            observe_exchange(
                &shared,
                &ctx,
                "Repeater",
                "lab.test",
                80,
                false,
                b"GET /start HTTP/1.1\r\nHost: lab.test\r\n\r\n",
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href=\"/next\">n</a><a href=\"https://lab.test/secure\">s</a><a href=\"http://other.test/far\">o</a>",
            );
            let mut links: Vec<String> = shared
                .crawl
                .links
                .lock()
                .iter()
                .map(|(o, p)| format!("{o}{p}"))
                .collect();
            links.sort();
            let item = shared
                .crawl
                .items
                .snapshot()
                .iter()
                .any(|e| e.path == "/start");
            (item, links)
        };
        let (item, links) = run(LiveCrawlOptions::default());
        assert!(item);
        assert_eq!(links, ["http://lab.test/next", "https://lab.test/secure"]);
        let (_, links) = run(LiveCrawlOptions {
            add_all_urls: true,
            ..Default::default()
        });
        assert_eq!(
            links,
            [
                "http://lab.test/next",
                "http://other.test/far",
                "https://lab.test/secure"
            ]
        );
        // "Add requested item to site map": the item only.
        let only_item = LiveCrawlOptions::default().from_tree(&serde_json::json!({
            "add_links": false, "add_all_urls": false, "add_item_itself": true,
            "add_same_domain": false, "add_urls_in_scope": false,
        }));
        let (item, links) = run(only_item);
        assert!(item && links.is_empty(), "{links:?}");
        let (item, _) = run(LiveCrawlOptions {
            add_item_itself: false,
            ..Default::default()
        });
        assert!(!item);
    }

    /// #1474: two tasks take the same exchange. One adds links on the same
    /// domain; the other allows every URL but adds no links. No single
    /// task allows a link to another domain, so none is added.
    #[test]
    fn two_tasks_do_not_pool_their_permissions() {
        crate::scan::register_scan_hooks();
        let shared = Shared::in_memory();
        shared.scan_cfg.enabled.store(true, Ordering::SeqCst);
        for crawl in [
            LiveCrawlOptions {
                add_links: true,
                add_same_domain: true,
                add_urls_in_scope: false,
                add_all_urls: false,
                ..Default::default()
            },
            LiveCrawlOptions {
                add_links: false,
                add_all_urls: true,
                ..Default::default()
            },
        ] {
            live_tasks(&shared).add(LiveTask {
                crawl,
                ..task(LiveKind::PassiveCrawl, LiveUrlScope::Everything)
            });
        }
        observe_exchange(
            &shared,
            &SendContext::capture(),
            "Repeater",
            "lab.test",
            80,
            false,
            b"GET /start HTTP/1.1\r\nHost: lab.test\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href=\"/next\">n</a><a href=\"http://other.test/far\">o</a>",
        );
        let links: Vec<String> = shared
            .crawl
            .links
            .lock()
            .iter()
            .map(|(o, p)| format!("{o}{p}"))
            .collect();
        assert_eq!(links, ["http://lab.test/next"]);
    }

    /// `crawler.live_passive_crawl.add_form_submissions`: a GET form's
    /// submission with its page values is added only when it is on (the
    /// bare actions are links); another domain's form only with all URLs.
    #[test]
    fn live_crawl_adds_form_targets_when_asked() {
        crate::scan::register_scan_hooks();
        let page = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<form action=\"search\"><input name=\"q\" value=\"a b\"><input name=\"cat\"></form><form method=\"post\" action=\"/login?next=1\"><input name=\"u\"></form><form action=\"http://other.test/x\"><input name=\"z\"></form>";
        let run = |crawl: LiveCrawlOptions| {
            let shared = Shared::in_memory();
            shared.scan_cfg.enabled.store(true, Ordering::SeqCst);
            live_tasks(&shared).add(LiveTask {
                crawl,
                ..task(LiveKind::PassiveCrawl, LiveUrlScope::Everything)
            });
            observe_exchange(
                &shared,
                &SendContext::capture(),
                "Repeater",
                "lab.test",
                80,
                false,
                b"GET /app/page HTTP/1.1\r\nHost: lab.test\r\n\r\n",
                page,
            );
            let mut links: Vec<String> = shared
                .crawl
                .links
                .lock()
                .iter()
                .map(|(o, p)| format!("{o}{p}"))
                .collect();
            links.sort();
            links
        };
        let links = ["http://lab.test/app/search", "http://lab.test/login?next=1"];
        assert_eq!(run(LiveCrawlOptions::default()), links);
        let on = LiveCrawlOptions::default()
            .from_tree(&serde_json::json!({"add_form_submissions": true}));
        assert_eq!(
            run(on),
            [links[0], "http://lab.test/app/search?q=a+b&cat=", links[1]]
        );
        let all = run(LiveCrawlOptions {
            add_all_urls: true,
            ..on
        });
        assert!(
            all.contains(&"http://other.test/x?z=".to_string()),
            "{all:?}"
        );
    }

    /// `crawler.live_passive_crawl.scope_type` / `custom_scope`: suite
    /// scope, or the enabled simple-mode include prefixes; advanced mode
    /// and exclusions are not something a live task holds.
    #[test]
    fn live_crawl_scope_reads_burps_scope_type() {
        use serde_json::json as j;
        assert_eq!(
            live_crawl_scope(&j!({"scope_type": "suite", "custom_scope": {"include": []}})),
            Some(LiveUrlScope::Suite)
        );
        assert_eq!(
            live_crawl_scope(&j!({"scope_type": "custom", "custom_scope": {
                "advanced_mode": false, "exclude": [],
                "include": [{"enabled": true, "prefix": "https://a.test/api"},
                            {"enabled": false, "prefix": "https://b.test/"}]}})),
            Some(LiveUrlScope::Custom(vec!["https://a.test/api".into()]))
        );
        assert_eq!(
            live_crawl_scope(&j!({"scope_type": "custom", "custom_scope": {
                "advanced_mode": true, "include": []}})),
            None
        );
        assert_eq!(
            live_crawl_scope(&j!({"scope_type": "custom", "custom_scope": {
                "include": [], "exclude": [{"enabled": true, "prefix": "https://a.test/x"}]}})),
            None
        );
        assert_eq!(live_crawl_scope(&j!({"add_links": true})), None);
    }

    /// #1028 review: a custom prefix matches at URL boundaries.
    #[test]
    fn custom_scope_prefixes_match_at_boundaries() {
        assert!(url_under("https://example.com/a", "https://example.com"));
        assert!(url_under(
            "https://EXAMPLE.com:443/a?x",
            "https://example.com/"
        ));
        assert!(!url_under(
            "https://example.com.attacker.test/",
            "https://example.com"
        ));
        assert!(!url_under("http://example.com/", "https://example.com"));
        assert!(!url_under(
            "https://example.com:8443/",
            "https://example.com"
        ));
        assert!(url_under(
            "https://example.com/api/v1",
            "https://example.com/api"
        ));
        assert!(url_under(
            "https://example.com/api?x=1",
            "https://example.com/api"
        ));
        assert!(!url_under(
            "https://example.com/apiary",
            "https://example.com/api"
        ));
        assert!(url_under("https://[::1]:8080/x", "https://[::1]:8080/"));
        assert!(!url_under("https://example.com/", "example.com"));
    }

    /// #1028 review: loaded ids are made unique, each task's taken
    /// locations come back, and the key tells scheme and form body
    /// parameter names apart.
    #[test]
    fn loaded_tasks_get_unique_ids_and_keep_their_locations() {
        let tasks = LiveTasks::default();
        let mut a = task(LiveKind::Audit, LiveUrlScope::Everything);
        a.id = 4;
        a.skip_duplicates = true;
        a.taken = vec!["k1".into()];
        let mut b = a.clone();
        b.taken.clear();
        tasks.replace_all(vec![a, b]);
        let ids: Vec<u64> = tasks.list().iter().map(|t| t.id).collect();
        assert_eq!(ids, [4, 5]);
        assert!(tasks.list().iter().all(|t| t.taken.is_empty()));
        // Task 5 has no memory of k1 and takes it; task 4 remembers it.
        assert!(tasks.take(LiveKind::Audit, "Repeater", "https://a/", true, "k1"));
        tasks.remove(5);
        assert!(!tasks.take(LiveKind::Audit, "Repeater", "https://a/", true, "k1"));
        assert_eq!(tasks.save_list()[0].taken, ["k1"]);
        assert_eq!(
            tasks.add(task(LiveKind::Audit, LiveUrlScope::Everything)),
            6
        );

        let post = |https: bool, body: &str| {
            HistEntry {
            method: "POST".into(),
            host: "a".into(),
            port: 443,
            https,
            path: "/f".into(),
            req_raw: format!(
                "POST /f HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n{body}"
            )
            .into_bytes()
            .into(),
            ..Default::default()
        }
        };
        assert_ne!(
            location_key(&post(true, "a=1")),
            location_key(&post(true, "b=1"))
        );
        assert_ne!(
            location_key(&post(true, "a=1")),
            location_key(&post(false, "a=1"))
        );
        assert_eq!(
            location_key(&post(true, "a=1")),
            location_key(&post(true, "a=2"))
        );
    }
}
