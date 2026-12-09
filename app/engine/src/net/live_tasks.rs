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
                    .any(|p| !p.is_empty() && url.starts_with(p)),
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

#[derive(Clone, Default)]
pub struct LiveTasks(Arc<Mutex<Inner>>);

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

    /// Replace every task (project load); ids continue after the largest.
    pub fn replace_all(&self, tasks: Vec<LiveTask>) {
        let mut g = self.0.lock();
        g.next_id = tasks.iter().map(|t| t.id).max().unwrap_or(0);
        g.tasks = tasks;
        g.seen.clear();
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
            if t.skip_duplicates && !seen.entry(t.id).or_default().insert(location.to_string()) {
                continue;
            }
            taken = true;
        }
        taken
    }
}

/// Burp's duplicate key: method, host, port, path and the parameter names.
fn location_key(e: &HistEntry) -> String {
    let (path, query) = e.path.split_once('?').unwrap_or((&e.path, ""));
    let mut names: Vec<&str> = query
        .split('&')
        .filter_map(|p| p.split('=').next())
        .filter(|n| !n.is_empty())
        .collect();
    names.sort_unstable();
    format!(
        "{} {}:{}{path}?{}",
        e.method,
        e.host,
        e.port,
        names.join("&")
    )
}

/// Run the added live tasks over one exchange of `tool`: a passive crawl
/// adds the response's links, an audit runs the passive checks (queued to
/// the live-audit worker when one runs).
pub fn observe(shared: &Shared, tool: &str, e: &HistEntry) {
    let tasks = live_tasks(shared);
    if tasks.is_empty() || e.path == "/favicon.ico" {
        return;
    }
    let Some(hooks) = scan_hooks() else {
        return;
    };
    let origin = history_host(e);
    let url = origin.clone() + &e.path;
    let within = in_scope(shared, &url);
    let loc = location_key(e);
    if tasks.take(LiveKind::PassiveCrawl, tool, &url, within, &loc)
        && let Some(resp) = &e.resp_raw
    {
        let mut links = shared.crawl.links.lock();
        for path in hooks.crawl_links(&origin, &e.path, resp) {
            links.insert((origin.clone(), path));
        }
    }
    if tasks.take(LiveKind::Audit, tool, &url, within, &loc) && !live_audit(shared).enqueue(e) {
        let issues = hooks.passive_check_live(shared, e);
        hooks.add_passive_issues(shared, issues);
    }
}

/// [`observe`] for a tool's own send (Repeater, Intruder), which has no
/// history row: the exchange as one.
pub fn observe_exchange(
    shared: &Shared,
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
    observe(shared, tool, &e);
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
        assert_eq!(location_key(&e), "GET a:443/x?a&b");
    }

    /// #1028 end to end: a Repeater send, through the one hook every tool
    /// send passes (`log_tool_exchange`), feeds a live passive crawl task
    /// that takes Repeater traffic; with no such task nothing is added.
    #[test]
    fn a_repeater_send_feeds_a_live_crawl_task() {
        crate::scan::register_scan_hooks();
        let shared = Shared::in_memory();
        let req = b"GET /start HTTP/1.1\r\nHost: lab.test\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href=\"/next\">n</a>";
        let up = Upstream {
            resp: Some(resp.to_vec()),
            error: None,
            protocol: Default::default(),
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
        let links = shared.crawl.links.lock();
        assert!(links.iter().any(|(_, p)| p == "/next"), "{links:?}");
    }
}
