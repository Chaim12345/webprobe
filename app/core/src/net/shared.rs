// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

pub struct Shared {
    pub mitm: crate::tls::MitmAuthority,
    pub history: crate::history::ProxyHistory,
    pub events: Mutex<Vec<String>>,
    /// Dashboard task 1, "Live passive crawl from Proxy": while on, links in
    /// proxied responses are added to the site map as unrequested items.
    pub crawl_capture: AtomicBool,
    /// Unrequested site-map items found by the live passive crawl:
    /// (origin "scheme://host[:port]", path).
    pub site_links: Mutex<std::collections::BTreeSet<(String, String)>>,
    /// Items requested by the crawler (site map contents that are not proxy
    /// history, as in Burp).
    pub crawl_items: crate::history::ProxyHistory,
    /// Report WebProbe-only passive checks (names Burp's KB does not have).
    pub extra_checks: AtomicBool,
    pub repeaters: Mutex<Vec<RepTab>>,
    /// The private listener of the embedded browser (0 until first opened).
    /// Browsers opened from WebProbe (main pid, profile dir), closed on exit.
    pub browsers: Mutex<Vec<(u32, String)>>,
    pub issues: Mutex<Vec<webprobe_support::issues::ScanIssue>>,
    /// Streaming responses (Settings > Network > HTTP; R-06).
    pub streaming: Mutex<crate::streaming::StreamSettings>,
    /// The Organizer's items (shared, so extensions can add and read them).
    pub organizer: Mutex<crate::organizer::Organizer>,
    /// What extensions sent to tools whose state is the desktop app's
    /// (Intruder, Comparer, Decoder); the app takes them every frame.
    pub tool_sends: Mutex<Vec<webprobe_support::ext::ToolSend>>,
    pub scan_enabled: AtomicBool,
    /// The active scanner's run state (claim, stop, pause, progress).
    pub scan: Arc<crate::scan_run::ScanRun>,
    /// The current scan run's dedup sets (swapped fresh at run start).
    pub scan_state: Mutex<Arc<webprobe_support::dedup::ScanDedup>>,
    /// Collaborator ids: the payload pool, registered ids and matching.
    pub oob: crate::oob::OobState,
    /// Stored input pairing of the current scan run (D-10).
    pub stored: crate::stored::StoredInputs,
    /// Passive-scan state across responses (password fields and values
    /// per host); project-scoped, cleared on project load.
    pub passive: crate::passive_state::PassiveState,
    /// Repeater: send in flight, its generation, status line, tab ids.
    pub rep: crate::repeater_run::RepeaterRun,
    /// The scan task queue (`tasks.rs`).
    pub tasks: Mutex<Vec<webprobe_support::tasks::ScanTask>>,
    /// Burp scan configuration "Audit speed" (burp.Zsv7): 0 fast, 1 normal, 2 thorough.
    pub scan_speed: AtomicU8,
    /// Which checks run and which insertion point types are attacked.
    // The scan configuration lives in tool_state (scan_config::shared_config).
    /// Burp scan configuration "Audit accuracy" (burp.Zgnf): 0 minimise false
    /// negatives, 1 normal, 2 minimise false positives.
    pub scan_accuracy: AtomicU8,
    /// unique locations already passively audited (CrawlDefaults.json max 1500)
    pub scan_locations: Mutex<std::collections::BTreeSet<String>>,
    /// Match and replace rule lists (Proxy options; separate request/response sets)
    pub mr_request: Mutex<Arc<crate::rules::CompiledMrRules>>,
    pub mr_response: Mutex<Arc<crate::rules::CompiledMrRules>>,
    /// Target scope entries; include/exclude patterns can be literal or regex.
    pub scope: Mutex<ScopeRules>,
    /// WebSocket Repeater connections.
    /// State of tools net does not know (WebSocket Repeater sessions, ...):
    /// each tool stores its own state type here (keeps `Shared` free of
    /// tool-module types).
    pub tool_state: ToolState,
    /// Front-end wake-up: the callback and its coalescing state.
    pub wakeup: WakeState,
    /// Id counters for the numbered things (history rows, issues, crawl items, tasks).
    pub ids: IdCounters,
    /// Session handling: rules, macros, the cookie jar and browser recovery.
    pub session: SessionState,
    /// How requests leave the proxy: upstream settings and rules, TLS bypass, client certificates, trust roots and the connection pools.
    pub egress: EgressState,
    /// Proxy interception: the on switch, the held queue and the request and response rules.
    pub intercept: InterceptState,
    /// Upstream connection behaviour and counters: keep-alive, h2c upgrade, open and pooled connections.
    pub conn: ConnState,
    /// The proxy listeners: their specs, running and restart flags, and the default port.
    pub listen: ListenState,
    /// WebSocket history, rules, interception switches and live sockets.
    pub ws: WsState,
    /// Diff-count state for the history table ("Diff count", burp.Zxwu.java:56).
    pub diff_tracker: Mutex<DiffTracker>,
    /// Extension host (Montoya-shaped, Path A): hooks run in the proxy pipeline.
    /// The extension hook source (the extension host, once ext_store or an
    /// extension call installs it). Trait object so net never names the
    /// host type.
    pub ext_hooks: Mutex<Box<dyn ExtHookSource>>,
    /// Host -> IP cache for the history "IP" column.
    pub ip_cache: Mutex<std::collections::HashMap<String, String>>,
    /// Exchanges sent by the tools (Repeater, Intruder, Scanner, ...), waiting
    /// for the Logger to collect them. Proxy traffic reaches the Logger
    /// through `history` instead.
    pub tool_log: Mutex<Vec<ToolExchange>>,
    /// Monotonic counter of proxied messages, for the status bar's activity read.
    pub messages: std::sync::atomic::AtomicUsize,
}

/// Minimum gap between front-end wake-ups (see [`Shared::wake`]).
pub const WAKE_COALESCE_MS: u64 = 50;

/// Milliseconds on a process-local monotonic clock, for wake coalescing.
pub fn wake_clock_ms() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

impl Shared {
    pub fn new() -> Arc<Self> {
        // Unit tests compile this lib with cfg(test); an in-memory CA keeps
        // them off the real user CA. Integration binaries and the app crate
        // compile it without cfg(test) and must inject a CA with
        // `with_ca_dir` instead of mutating the process environment.
        #[cfg(any(test, feature = "test-ca"))]
        let mitm =
            crate::tls::MitmAuthority::in_memory().expect("failed to initialize in-memory test CA");
        #[cfg(not(any(test, feature = "test-ca")))]
        let mitm = crate::tls::MitmAuthority::new().expect("failed to initialize local HTTPS CA");
        Self::with_authority(mitm)
    }

    /// A `Shared` whose CA exists only in memory: every test uses this (or
    /// `with_ca_dir`) so no test reads or creates the user's CA.
    pub fn in_memory() -> Arc<Self> {
        Self::with_ca_dir(None).expect("failed to initialize in-memory test CA")
    }

    /// Build a `Shared` on an explicitly chosen CA: `Some(dir)` loads or
    /// creates `dir/ca.json`, `None` keeps the CA in memory. Test harnesses
    /// inject a private directory here rather than mutating the process
    /// environment, which every other test thread shares.
    pub fn with_ca_dir(dir: Option<std::path::PathBuf>) -> Result<Arc<Self>, String> {
        Ok(Self::with_authority(
            crate::tls::MitmAuthority::load_or_create(dir)?,
        ))
    }

    fn with_authority(mitm: crate::tls::MitmAuthority) -> Arc<Self> {
        Arc::new(Self {
            mitm,
            history: Default::default(),
            events: Mutex::new(Vec::new()),
            extra_checks: AtomicBool::new(false),
            crawl_capture: AtomicBool::new(true),
            site_links: Mutex::new(std::collections::BTreeSet::new()),
            crawl_items: Default::default(),
            repeaters: Mutex::new(vec![RepTab {
                id: 1,
                name: "1".into(),
                host: String::new(),
                port: 80,
                https: false,
                // QA hook: WEBPROBE_SEED_REPEATER=<file> loads a request so the
                // editor (line numbers, hex, find, font size) can be inspected.
                request: std::env::var("WEBPROBE_SEED_REPEATER")
                    .ok()
                    .and_then(|p| {
                        crate::util::read_text_file_capped(
                            std::path::Path::new(&p),
                            crate::util::MAX_TEXT_FILE_BYTES,
                        )
                        .ok()
                    })
                    .unwrap_or_default(),
                response: None,
                result_line: String::new(),
                history: Vec::new(),
                hist_pos: 0,
                response_sources: Vec::new(),
                ws: None,
            }]),
            messages: std::sync::atomic::AtomicUsize::new(0),
            browsers: Mutex::new(Vec::new()),
            issues: Mutex::new(Vec::new()),
            streaming: Mutex::new(crate::streaming::StreamSettings::default()),
            organizer: Mutex::new(crate::organizer::Organizer::new()),
            tool_sends: Mutex::new(Vec::new()),
            scan: Default::default(),
            scan_state: Default::default(),
            oob: Default::default(),
            stored: Default::default(),
            passive: Default::default(),
            rep: Default::default(),
            scan_enabled: AtomicBool::new(true),
            tasks: Mutex::new(Vec::new()),

            // AuditDefaults.json: scan_speed / scan_accuracy "normal"
            scan_speed: AtomicU8::new(1),
            scan_accuracy: AtomicU8::new(1),
            scan_locations: Mutex::new(std::collections::BTreeSet::new()),
            mr_request: Mutex::new(Arc::new(crate::rules::CompiledMrRules::default())),
            mr_response: Mutex::new(Arc::new(crate::rules::CompiledMrRules::default())),
            scope: Mutex::new(ScopeRules::default()),
            ws: WsState::default(),
            listen: ListenState::default(),
            conn: ConnState::default(),
            intercept: InterceptState::default(),
            egress: EgressState::default(),
            session: SessionState::default(),
            ids: IdCounters::default(),
            wakeup: WakeState::default(),
            tool_state: ToolState::new(),
            diff_tracker: Mutex::new(DiffTracker::default()),
            ext_hooks: Mutex::new(Box::new(NoExtHooks)),
            ip_cache: Mutex::new(std::collections::HashMap::new()),
            tool_log: Mutex::new(Vec::new()),
        })
    }

    /// Structured, traffic-free operational event, also shown in the UI.
    pub fn event(
        &self,
        level: crate::diagnostics::Level,
        code: &'static str,
        message: &'static str,
        fields: &[crate::diagnostics::Field],
    ) {
        crate::diagnostics::emit(level, code, message, fields);
        self.log(&crate::diagnostics::summary(code, message, fields));
    }

    /// Legacy UI-only messages. Never forward these to an external subscriber:
    /// some callers include traffic, extension output or arbitrary error text.
    /// The scan run's current dedup sets (the ones swapped in when the
    /// latest scan run started; `Shared::new`'s until then).
    pub fn scan_dedup(&self) -> Arc<webprobe_support::dedup::ScanDedup> {
        Arc::clone(&self.scan_state.lock())
    }

    pub fn log(&self, msg: &str) {
        let ts = util::now_secs();
        {
            let mut ev = self.events.lock();
            ev.push(format!("[{ts}] {msg}"));
            let n = ev.len();
            if n > 500 {
                ev.drain(..n - 500);
            }
        }
        self.wake();
    }

    /// Add crawl-only site map items (Target), bodies in the on-disk store
    /// like Proxy history.
    pub fn add_crawl_items(&self, items: impl IntoIterator<Item = HistEntry>) {
        self.crawl_items.extend(items);
    }

    pub fn push_history(&self, e: HistEntry) {
        self.history.push(e);
        self.messages.fetch_add(1, Ordering::SeqCst);
        self.wake();
    }

    /// Install the front end's wake-up call (see `waker`).
    pub fn set_waker(&self, f: Arc<dyn Fn() + Send + Sync>) {
        *self.wakeup.waker.lock() = Some(f);
    }

    /// The next id for a held intercept item. HTTP requests, responses and
    /// WebSocket frames share one queue, so they share this one sequence:
    /// forward and drop find an item by id alone.
    pub fn next_queue_item_id(&self) -> u64 {
        self.intercept.next_id.fetch_add(1, Ordering::SeqCst)
    }

    /// Tell the front end that something it shows has changed.
    ///
    /// Every proxied exchange wakes twice (its log line and its history
    /// entry), so at thousands of requests per second the front end was
    /// asked to repaint thousands of times per second; each repaint rebuilt
    /// the UI and stalled the proxy threads on the locks the frame took.
    /// Calls inside [`WAKE_COALESCE_MS`] of the last delivered wake are
    /// skipped: the frame already on its way shows their state, and the
    /// front end's periodic repaint covers the tail of a burst.
    pub fn wake(&self) {
        self.wake_at(wake_clock_ms());
    }

    /// [`Shared::wake`] with the clock reading supplied by the caller, so
    /// tests can pin the clock instead of sleeping.
    pub(crate) fn wake_at(&self, now: u64) {
        let f = self.wakeup.waker.lock().clone();
        let Some(f) = f else { return };
        {
            // Claim the window under the lock: when two threads race, the
            // loser's event is already visible to the winner's frame.
            let mut last = self.wakeup.last_ms.lock();
            if let Some(prev) = *last
                && now.saturating_sub(prev) < WAKE_COALESCE_MS
            {
                self.wakeup.coalesced.fetch_add(1, Ordering::SeqCst);
                return;
            }
            *last = Some(now);
        }
        f();
    }

    pub fn count_waiting(&self) -> usize {
        self.intercept.queue.lock().len()
    }

    /// The upstream route for a destination host (Settings > Network >
    /// Upstream proxy servers, then the global setting).
    pub fn upstream_for(&self, host: &str) -> crate::upstream::UpstreamConfig {
        crate::upstream::choose(
            &self.egress.rules.lock(),
            &self.egress.upstream.lock(),
            host,
        )
    }

    /// Extension request hooks (Montoya-shaped, Path A): run every enabled
    /// extension in registration order; false means one dropped the message.
    /// The registry is only locked to take the list, not while hooks run.
    /// `ann` collects the exchange's Montoya annotations (comment and
    /// highlight for Proxy history).
    pub fn ext_handle_request(
        &self,
        svc: &webprobe_support::ext::HttpService,
        method: &str,
        path: &str,
        req: &mut Vec<u8>,
        ann: &mut webprobe_support::ext::Annotations,
    ) -> bool {
        let exts = self.ext_hooks.lock().active_hooks();
        if exts.is_empty() {
            return true;
        }
        let pass =
            webprobe_support::ext::run_request_hooks_annotated(&exts, svc, method, path, req, ann);
        self.collect_ext_issues(&exts, &svc.host, path);
        pass
    }

    /// Extension response hooks: false means one dropped the message. Issues
    /// the extensions reported are added for `host` + `path`.
    pub fn ext_handle_response(
        &self,
        svc: &webprobe_support::ext::HttpService,
        method: &str,
        path: &str,
        req: &[u8],
        resp: &mut Vec<u8>,
        ann: &mut webprobe_support::ext::Annotations,
    ) -> bool {
        let exts = self.ext_hooks.lock().active_hooks();
        if exts.is_empty() {
            return true;
        }
        let pass = webprobe_support::ext::run_response_hooks_annotated(
            &exts, svc, method, path, req, resp, ann,
        );
        self.collect_ext_issues(&exts, &svc.host, path);
        pass
    }

    fn collect_ext_issues(
        &self,
        exts: &[Arc<dyn webprobe_support::ext::ProxyHooks>],
        host: &str,
        path: &str,
    ) {
        let issues: Vec<webprobe_support::issues::ScanIssue> = exts
            .iter()
            .flat_map(|e| e.take_issues())
            .map(|i| webprobe_support::issues::ScanIssue {
                id: 0,
                sev: match i.severity.to_ascii_lowercase().as_str() {
                    s @ ("high" | "medium" | "low") => s.to_string(),
                    _ => "info".to_string(),
                },
                type_id: scan_hooks().map(|h| h.issue_type_id(&i.name)).unwrap_or(0),
                name: i.name,
                host: if i.host.is_empty() {
                    host.to_string()
                } else {
                    i.host
                },
                path: if i.path.is_empty() {
                    path.split('?').next().unwrap_or("").to_string()
                } else {
                    i.path
                },
                detail: i.detail,
                false_positive: false,
                confidence: match i.confidence.as_str() {
                    c @ ("Certain" | "Firm" | "Tentative") => c.to_string(),
                    _ => "Tentative".to_string(),
                },
                ts: util::now_secs(),
                evidence: Vec::new(),
                ident: String::new(),
            })
            .collect();
        if let Some(hooks) = scan_hooks() {
            hooks.add_issues(self, issues);
        }
    }
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;
    use crate::diagnostics::{Field, Level};

    #[test]
    fn structured_events_keep_ui_ring_bounded_and_wake_frontend() {
        let shared = Shared::new();
        let wakes = Arc::new(AtomicUsize::new(0));
        let counter = wakes.clone();
        shared.set_waker(Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        }));
        for i in 0..503 {
            shared.event(
                Level::Info,
                "test.event",
                "Test event",
                &[Field::Count("n", i)],
            );
        }
        let events = shared.events.lock();
        assert_eq!(events.len(), 500);
        assert!(
            events
                .first()
                .unwrap()
                .ends_with("test.event: Test event n=3")
        );
        assert!(
            events
                .last()
                .unwrap()
                .ends_with("test.event: Test event n=502")
        );
        // Wakes are coalesced (see `Shared::wake`): every event either woke the
        // frontend or was counted as coalesced, and the first one always woke it.
        let woke = wakes.load(Ordering::SeqCst) as u64;
        assert!(woke >= 1);
        assert_eq!(woke + shared.wakeup.coalesced.load(Ordering::SeqCst), 503);
    }

    #[test]
    fn scanner_rejection_does_not_log_request_or_cookie() {
        let shared = Shared::new();
        crate::scan::start_active_scan(
            shared.clone(),
            HistEntry {
                req_raw: b"GET /?token=secret-query HTTP/1.1\r\nCookie: secret-cookie\r\n\r\n"
                    .to_vec()
                    .into(),
                ..Default::default()
            },
            &[],
            &[],
        );
        let events = shared.events.lock().join("\n");
        assert!(events.contains("scan.missing_host"));
        assert!(!events.contains("secret"));
        assert!(!events.contains("Cookie"));
    }
}
