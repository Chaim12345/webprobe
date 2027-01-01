//! #1028: live tasks added from the Dashboard's "New live task" dialog, as
//! in Burp: a live audit or a live passive crawl over the traffic of the
//! chosen tools (Proxy, Repeater, Intruder), limited to every URL, the
//! suite scope or custom URL prefixes, optionally taking each location
//! once. They run beside the two built-in tasks ("Live passive crawl from
//! Proxy" and "Live audit from Proxy"). The list lives in a tool-state
//! slot, so `Shared` gains no field (ADR 0002).
//!
//! UG-2: a live audit may be active. This module only collects what such a
//! task takes; the engine's live-active feeder turns the queue into scan
//! tasks, since `net` does not reach the task runner.
use std::collections::{HashSet, VecDeque};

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
    /// URL prefixes ("https://host/path"); a blank line takes nothing. What
    /// custom scopes were before they had rules; tasks saved then keep theirs.
    Custom(Vec<String>),
    /// Include and exclude rules, as the suite scope has.
    Own(ScopeRules),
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
    /// A live audit that sends attack requests (UG-2). Off unless the user
    /// chooses it; older project files have only passive tasks.
    #[serde(default)]
    pub active: bool,
    /// The library configurations an active audit was made with, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub configs: Vec<String>,
    /// The scanner settings an active audit runs with, taken when the task
    /// was made; None takes the settings in force when items are audited.
    /// Kept as saved: `net` does not read it (the live-active feeder does).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<serde_json::Value>,
    /// An active audit's own resource pool, likewise; None uses the
    /// default one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<serde_json::Value>,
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
    /// Add the submissions of the response's forms (off by default, as in
    /// Burp): a GET form's as a link, a POST form's as a [`FoundForm`]. They
    /// pass the same domain and scope filter as links.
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

/// What submitting the forms of a page would request.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FormTargets {
    /// GET forms, as links: (origin, host, path), with the fields' page values
    /// as the query. (A form's bare action is already one of the page's links.)
    pub links: Vec<(String, String, String)>,
    /// POST forms, with the host each goes to.
    pub posts: Vec<(String, FoundForm)>,
}

/// The submissions of the forms in `resp`, the page at `path` of `origin`,
/// with the values that the page gives the fields.
pub fn form_targets(origin: &str, path: &str, resp: &[u8]) -> FormTargets {
    let mut out = FormTargets::default();
    for form in webprobe_crawl::page_forms::page_forms(origin, path, resp) {
        let Some(bits) = url_bits(&form.spec.action) else {
            continue;
        };
        let (to, host) = (bits.origin(), bits.host.clone());
        let Some((path, request)) = form.request_as_page(origin, &format!("{origin}{path}")) else {
            continue;
        };
        if form.spec.method == "POST" {
            let fields = form.spec.fields.iter().map(|f| f.name.clone()).collect();
            let form = FoundForm {
                origin: to,
                path,
                fields,
                request: String::from_utf8_lossy(&request).into_owned(),
            };
            out.posts.push((host, form));
        } else if !form.spec.fields.is_empty() {
            let link = (to, host, path);
            if !out.links.contains(&link) {
                out.links.push(link);
            }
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
        let o = bits.origin();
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

impl UrlBits<'_> {
    /// "scheme://host", with the port when it is not the scheme's own.
    fn origin(&self) -> String {
        let default = if self.scheme == "https" { 443 } else { 80 };
        let host = match self.host.contains(':') {
            true => format!("[{}]", self.host),
            false => self.host.clone(),
        };
        match self.port == default {
            true => format!("{}://{host}", self.scheme),
            false => format!("{}://{host}:{}", self.scheme, self.port),
        }
    }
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
                LiveUrlScope::Own(scope) => holds(scope, url),
            }
    }

    /// The Dashboard card title, Burp's shape: "Live audit from Proxy and
    /// Repeater (suite scope)".
    pub fn title(&self) -> String {
        let kind = match self.kind {
            LiveKind::Audit if self.active => "Live audit (active)",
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
            LiveUrlScope::Custom(_) | LiveUrlScope::Own(_) => "custom scope",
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
    /// What each active audit has taken and not yet started on.
    queue: HashMap<u64, VecDeque<Queued>>,
    /// The scan task now auditing each active audit's items.
    batches: HashMap<u64, Batch>,
    /// Items each active audit has audited, and refused on a full queue.
    tallies: HashMap<u64, (usize, usize)>,
}

/// One item waiting for an active audit, with its location key.
struct Queued {
    location: String,
    entry: HistEntry,
}

struct Batch {
    scan_id: u64,
    locations: Vec<String>,
}

/// Items one active audit holds waiting; past this, new ones are refused
/// (and not remembered as taken), so memory stays bounded.
pub const QUEUE_MAX: usize = 1000;

/// What a task's Dashboard card shows, without cloning the task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveCard {
    pub id: u64,
    pub title: String,
    pub kind: LiveKind,
    pub active: bool,
    pub paused: bool,
    pub queued: usize,
    pub audited: usize,
    pub refused: usize,
}

/// The task list; a lock that keeps the passive checks run on a tool's own
/// thread (no live-audit worker) one at a time; and a lock held while the
/// active queue is turned into scan tasks or thrown away, so a project
/// switch cannot fall between the two.
#[derive(Clone, Default)]
pub struct LiveTasks(Arc<Mutex<Inner>>, Arc<Mutex<()>>, Arc<Mutex<()>>);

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
        g.queue.remove(&id);
        g.batches.remove(&id);
        g.tallies.remove(&id);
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
        g.queue.clear();
        g.batches.clear();
        g.tallies.clear();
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
    /// locations. Items an active audit has not finished are not saved, so
    /// their locations are left out and they are taken again when seen.
    pub fn save_list(&self) -> Vec<LiveTask> {
        let g = self.0.lock();
        g.tasks
            .iter()
            .map(|t| {
                let mut t = t.clone();
                if let Some(seen) = g.seen.get(&t.id) {
                    let waiting = g.queue.get(&t.id).into_iter().flatten();
                    let unfinished: HashSet<&String> = waiting
                        .map(|q| &q.location)
                        .chain(g.batches.get(&t.id).into_iter().flat_map(|b| &b.locations))
                        .collect();
                    t.taken = seen
                        .iter()
                        .filter(|l| !unfinished.contains(l))
                        .cloned()
                        .collect();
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
        // An active audit collects with [`LiveTasks::queue_active`].
        for t in tasks
            .iter()
            .filter(|t| t.kind == kind && !(t.active && kind == LiveKind::Audit))
        {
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

/// The active audits' queues (UG-2).
impl LiveTasks {
    /// Queue the exchange for every active audit that takes it: each
    /// location once when the task skips duplicates.
    pub fn queue_active(
        &self,
        tool: &str,
        url: &str,
        in_scope: bool,
        location: &str,
        e: &HistEntry,
    ) {
        let mut g = self.0.lock();
        let Inner {
            tasks,
            seen,
            queue,
            tallies,
            ..
        } = &mut *g;
        for t in tasks
            .iter()
            .filter(|t| t.kind == LiveKind::Audit && t.active)
        {
            if !t.accepts(tool, url, in_scope)
                || (t.skip_duplicates && seen.get(&t.id).is_some_and(|s| s.contains(location)))
            {
                continue;
            }
            let waiting = queue.entry(t.id).or_default();
            if waiting.len() >= QUEUE_MAX {
                tallies.entry(t.id).or_default().1 += 1;
                continue;
            }
            if t.skip_duplicates {
                let set = seen.entry(t.id).or_default();
                if set.len() < SEEN_MAX {
                    set.insert(location.to_string());
                }
            }
            waiting.push_back(Queued {
                location: location.to_string(),
                entry: e.clone(),
            });
        }
    }

    /// Hold this while turning the queue into scan tasks.
    pub fn feeding(&self) -> webprobe_support::sync::MutexGuard<'_, ()> {
        self.2.lock()
    }

    /// The active audits that can start on items now: not paused, with
    /// items waiting and no scan task of theirs still open.
    pub fn ready(&self) -> Vec<LiveTask> {
        let g = self.0.lock();
        g.tasks
            .iter()
            .filter(|t| {
                !t.paused
                    && !g.batches.contains_key(&t.id)
                    && g.queue.get(&t.id).is_some_and(|q| !q.is_empty())
            })
            .cloned()
            .collect()
    }

    /// Take up to `most` waiting items of task `id`, oldest first, each with
    /// its location.
    pub fn drain(&self, id: u64, most: usize) -> Vec<(String, HistEntry)> {
        let mut g = self.0.lock();
        let Some(waiting) = g.queue.get_mut(&id) else {
            return Vec::new();
        };
        let n = waiting.len().min(most);
        waiting.drain(..n).map(|q| (q.location, q.entry)).collect()
    }

    /// Forget a location that was taken but will not be audited.
    pub fn forget(&self, id: u64, location: &str) {
        if let Some(seen) = self.0.lock().seen.get_mut(&id) {
            seen.remove(location);
        }
    }

    /// Scan task `scan_id` audits these locations for task `id`.
    pub fn started(&self, id: u64, scan_id: u64, locations: Vec<String>) {
        self.0
            .lock()
            .batches
            .insert(id, Batch { scan_id, locations });
    }

    /// Task `id`'s scan task ended with `audited` items done.
    pub fn ended(&self, id: u64, audited: usize) {
        let mut g = self.0.lock();
        g.batches.remove(&id);
        g.tallies.entry(id).or_default().0 += audited;
    }

    /// The open scan tasks, as (live task id, scan task id).
    pub fn batches(&self) -> Vec<(u64, u64)> {
        let g = self.0.lock();
        g.batches.iter().map(|(id, b)| (*id, b.scan_id)).collect()
    }

    /// The scan task now auditing for task `id`.
    pub fn batch_of(&self, id: u64) -> Option<u64> {
        self.0.lock().batches.get(&id).map(|b| b.scan_id)
    }

    /// Whether scan task `scan_id` belongs to a live audit.
    pub fn is_batch(&self, scan_id: u64) -> bool {
        self.0.lock().batches.values().any(|b| b.scan_id == scan_id)
    }

    /// Items waiting for task `id`.
    pub fn queued(&self, id: u64) -> usize {
        self.0.lock().queue.get(&id).map_or(0, VecDeque::len)
    }

    /// No scan task is open and no task that is not paused has items.
    pub fn idle(&self) -> bool {
        let g = self.0.lock();
        g.batches.is_empty()
            && g.tasks
                .iter()
                .filter(|t| !t.paused)
                .all(|t| g.queue.get(&t.id).is_none_or(VecDeque::is_empty))
    }

    /// Drop every waiting item (the project is being replaced).
    pub fn clear_queues(&self) {
        let _feeding = self.feeding();
        let mut g = self.0.lock();
        g.queue.clear();
        g.batches.clear();
        g.tallies.clear();
    }

    /// The Dashboard cards.
    pub fn cards(&self) -> Vec<LiveCard> {
        let g = self.0.lock();
        g.tasks
            .iter()
            .map(|t| {
                let (audited, refused) = g.tallies.get(&t.id).copied().unwrap_or_default();
                LiveCard {
                    id: t.id,
                    title: t.title(),
                    kind: t.kind,
                    active: t.active && t.kind == LiveKind::Audit,
                    paused: t.paused,
                    queued: g.queue.get(&t.id).map_or(0, VecDeque::len),
                    audited,
                    refused,
                }
            })
            .collect()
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
/// response's links, a passive audit runs the passive checks on the
/// live-audit worker, in order, and an active audit queues the item. While
/// task execution is paused the exchange waits for the passive ones, and an
/// active audit's queue is held. An exchange without a response is left out
/// (it would only use up a location).
pub fn observe(shared: &Shared, tool: &str, e: &HistEntry, ctx: &SendContext) {
    let tasks = live_tasks(shared);
    if tasks.is_empty() || e.path == "/favicon.ico" || e.resp_raw.is_none() {
        return;
    }
    let origin = history_host(e);
    let url = origin.clone() + &e.path;
    let within = in_suite_scope(shared, &url);
    let loc = location_key(e);
    tasks.queue_active(tool, &url, within, &loc, e);
    if shared.scan.engine_paused.load(Ordering::SeqCst) {
        let (tool, e) = (tool.to_string(), Box::new(e.clone()));
        live_audit(shared).hold(live_audit::Held::Added(tool, e, ctx.clone()));
        return;
    }
    run_added(shared, tool, e, |e| {
        if !live_audit(shared).enqueue_wait(e, ctx.clone())
            && let Some(hooks) = scan_hooks()
        {
            // No worker: run here, one at a time across the tools' threads.
            let _one = tasks.1.lock();
            let issues = hooks.passive_check_live(shared, e);
            hooks.add_passive_issues(shared, issues);
        }
    });
}

/// Run the passive live tasks the user added over one exchange; `audit` runs
/// the passive checks when one of them takes it.
pub(super) fn run_added(
    shared: &Shared,
    tool: &str,
    e: &HistEntry,
    audit: impl FnOnce(&HistEntry),
) {
    let tasks = live_tasks(shared);
    let origin = history_host(e);
    let url = origin.clone() + &e.path;
    let within = in_suite_scope(shared, &url);
    let loc = location_key(e);
    let (Some(resp), Some(hooks)) = (&e.resp_raw, scan_hooks()) else {
        return;
    };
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
        let in_scope = |u: &str| in_suite_scope(shared, u);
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
            form_targets(&origin, &e.path, resp)
        } else {
            FormTargets::default()
        };
        let adds_form = |o: &str, path: &str, host: &str| {
            opts.adds_form(&format!("{o}{path}"), host, &e.host, in_scope)
        };
        let posts = forms.posts.into_iter();
        let posts = posts.filter(|(host, form)| adds_form(&form.origin, &form.path, host));
        let posts: Vec<_> = posts.map(|(_, form)| form).collect();
        let filled = {
            let mut forms = shared.crawl.forms.lock();
            let was_full = forms.is_full();
            forms.extend(posts);
            (forms.is_full() && !was_full).then(|| forms.len())
        };
        if let Some(most) = filled {
            shared.log(&format!(
                "Live passive crawl: the site map has {most} POST forms, further ones are left out"
            ));
        }
        let mut links = shared.crawl.links.lock();
        for (o, host, path) in found {
            if opts.adds_link(&format!("{o}{path}"), &host, &e.host, in_scope) {
                links.insert((o, path));
            }
        }
        for (o, host, path) in forms.links {
            if adds_form(&o, &path, &host) {
                links.insert((o, path));
            }
        }
    }
    if tasks.take(LiveKind::Audit, tool, &url, within, &loc) {
        audit(e);
    }
}

/// Whether `url` is in the suite scope. A scope with no include rule takes
/// nothing (#1122: no enabled include rule means nothing is in scope).
fn in_suite_scope(shared: &Shared, url: &str) -> bool {
    holds(&shared.scope.lock(), url)
}

fn holds(scope: &ScopeRules, url: &str) -> bool {
    scope.has_includes() && scope.in_scope(url)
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
            active: false,
            configs: Vec::new(),
            settings: None,
            pool: None,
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
            interim: Vec::new(),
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
        shared.scan.engine_paused.store(true, Ordering::SeqCst);
        send(&shared);
        assert!(shared.crawl.links.lock().is_empty(), "paused");
        // Resume runs it over what was sent meanwhile.
        shared.scan.engine_paused.store(false, Ordering::SeqCst);
        live_audit(&shared).release(&shared);
        assert!(!shared.crawl.links.lock().is_empty(), "resumed");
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

    /// #2473: a page's POST form is an item that was not requested, once for
    /// all the pages that have it, and only where links are added too.
    #[test]
    fn a_post_form_is_found_once_and_never_sent() {
        crate::scan::register_scan_hooks();
        let shared = Shared::in_memory();
        live_tasks(&shared).add(LiveTask {
            crawl: LiveCrawlOptions {
                add_form_submissions: true,
                ..Default::default()
            },
            ..task(LiveKind::PassiveCrawl, LiveUrlScope::Everything)
        });
        let see = |path: &str, token: &str| {
            let page = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
                 <form method=post action=/order?step=2><input type=hidden name=token value={token}>\
                 <input name=city value='Tel Aviv'></form>\
                 <form method=post action=http://other.test/x><input name=z></form>"
            );
            observe_exchange(
                &shared,
                &SendContext::capture(),
                "Repeater",
                "lab.test",
                8080,
                false,
                format!("GET {path} HTTP/1.1\r\nHost: lab.test:8080\r\n\r\n").as_bytes(),
                page.as_bytes(),
            );
        };
        see("/cart", "one");
        see("/basket", "two");
        let forms = shared.crawl.forms.lock().clone();
        let forms: Vec<_> = forms.iter().collect();
        assert_eq!(forms.len(), 1, "{forms:?}");
        let form = forms[0];
        assert_eq!(
            (form.origin.as_str(), form.path.as_str()),
            ("http://lab.test:8080", "/order?step=2")
        );
        assert!(
            form.request
                .starts_with("POST /order?step=2 HTTP/1.1\r\nHost: lab.test:8080\r\n"),
            "{}",
            form.request
        );
        assert!(
            form.request
                .contains("\r\nContent-Type: application/x-www-form-urlencoded\r\n"),
            "{}",
            form.request
        );
        assert!(
            form.request.ends_with("\r\n\r\ntoken=one&city=Tel+Aviv"),
            "{}",
            form.request
        );
        assert!(shared.history.is_empty(), "nothing was sent");
    }

    #[test]
    fn a_form_that_goes_to_an_ipv6_address_keeps_its_brackets() {
        let page = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\
            <form method=post action=http://[::1]:8080/x><input name=a></form>\
            <form action=https://[::1]/y><input name=b></form>";
        let found = form_targets("http://lab.test", "/", page);
        assert_eq!(found.posts[0].1.origin, "http://[::1]:8080");
        assert_eq!(found.links[0].0, "https://[::1]");
    }

    /// #2473: a custom scope has include and exclude rules, and is saved with
    /// them. A task saved with prefixes reads as it was.
    #[test]
    fn a_custom_scope_leaves_out_what_its_exclude_rules_name() {
        let own = |rules| LiveUrlScope::Own(ScopeRules::new(rules));
        let t = task(
            LiveKind::Audit,
            own(vec![
                ScopeRule::for_prefix("https://h.test/", true),
                ScopeRule::for_prefix("https://h.test/logout", false),
            ]),
        );
        let check = |t: &LiveTask| {
            assert!(t.accepts("Repeater", "https://h.test/a", false));
            assert!(!t.accepts("Repeater", "https://h.test/logout", true));
            assert!(!t.accepts("Repeater", "https://other.test/a", true));
        };
        check(&t);
        let back: LiveTask = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
        assert_eq!(back, t);
        check(&back);
        // Nothing but excludes, and no rule at all, take nothing.
        for rules in [
            vec![ScopeRule::for_prefix("https://h.test/logout", false)],
            Vec::new(),
        ] {
            let t = task(LiveKind::Audit, own(rules));
            assert!(!t.accepts("Repeater", "https://h.test/a", true));
        }
        let advanced = AdvancedScopeRule {
            enabled: true,
            include: true,
            protocol: ScopeProtocol::Https,
            host: "^h\\.test$".into(),
            port: String::new(),
            file: "^/api".into(),
        };
        let scope = ScopeRules::with_advanced(Vec::new(), vec![advanced], true);
        let t = task(LiveKind::Audit, LiveUrlScope::Own(scope));
        let back: LiveTask = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
        assert_eq!(back, t);
        assert!(back.accepts("Repeater", "https://h.test/api/1", false));
        assert!(!back.accepts("Repeater", "http://h.test/api/1", false));
        let old: LiveUrlScope = serde_json::from_str(r#"{"Custom":["https://h.test/a"]}"#).unwrap();
        assert_eq!(old, LiveUrlScope::Custom(vec!["https://h.test/a".into()]));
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
