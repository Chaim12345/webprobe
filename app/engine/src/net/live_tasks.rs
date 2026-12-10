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
        let mut g = self.0.lock();
        let Inner { tasks, seen, .. } = &mut *g;
        let mut taken = false;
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
            taken = true;
        }
        taken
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
    if tasks.take(LiveKind::PassiveCrawl, tool, &url, within, &loc) {
        if tool != "Proxy" {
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
        let mut links = shared.crawl.links.lock();
        for path in hooks.crawl_links(&origin, &e.path, resp) {
            links.insert((origin.clone(), path));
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
