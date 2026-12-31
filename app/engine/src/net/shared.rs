// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

crate::net::tool_slot!(
    /// Streaming responses settings (Settings > Network > HTTP; R-06).
    pub StreamingSlot(Mutex<webprobe_support::streaming::StreamSettings>)
);

crate::net::tool_slot!(
    /// Passive-scan state across responses.
    pub PassiveSlot(webprobe_scan_state::passive_state::PassiveState)
);

crate::net::tool_slot!(
    /// The Organizer's items.
    pub OrganizerSlot(super::organizer_store::OrganizerStore)
);

pub struct Shared {
    pub mitm: webprobe_support::tls::MitmAuthority,
    pub history: webprobe_session::history::ProxyHistory,
    pub events: Mutex<Vec<String>>,
    pub repeaters: Mutex<Vec<RepTab>>,
    /// The private listener of the embedded browser (0 until first opened).
    pub issues: issue_store::IssueStore,
    /// The active scanner's run state (claim, stop, pause, progress).
    pub scan: Arc<webprobe_scan_state::scan_run::ScanRun>,
    /// Collaborator ids: the payload pool, registered ids and matching.
    pub oob: webprobe_collab::oob::OobState,
    /// Repeater: send in flight, its generation, status line, tab ids.
    pub rep: webprobe_repeater_run::repeater_run::RepeaterRun,
    /// The scan task queue (`tasks.rs`).
    pub tasks: Mutex<Vec<webprobe_support::tasks::ScanTask>>,
    /// Match and replace rule lists (Proxy options; separate request/response sets)
    pub mr: super::match_replace_state::MatchReplaceState,
    /// Target scope entries; include/exclude patterns can be literal or regex.
    pub scope: Mutex<ScopeRules>,
    /// WebSocket Repeater connections.
    /// State of tools net does not know (WebSocket Repeater sessions, ...):
    /// each tool stores its own state type here (keeps `Shared` free of
    /// tool-module types).
    pub tool_state: ToolState,
    /// Scanner switches and settings that are not part of the scan configuration: live audit, speed, accuracy, extra checks and the passive location cap.
    pub scan_cfg: ScanSettings,
    /// Crawler and site map state of the proxy: the capture switch, discovered links and crawl-only items.
    pub crawl: CrawlState,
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
    /// Extension host (Montoya-shaped, Path A): hooks run in the proxy pipeline.
    /// The extension hook source (the extension host, once ext_store or an
    /// extension call installs it). Trait object so net never names the
    /// host type.
    pub ext_hooks: Mutex<Box<dyn ExtHookSource>>,
    /// What the engine has for the desktop UI, one typed queue (AR-07):
    /// tool exchanges for the Logger and extension sends to Intruder,
    /// Comparer and Decoder. The app takes them every frame.
    pub ui_events: UiEvents,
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
        let mitm = webprobe_support::tls::MitmAuthority::in_memory()
            .expect("failed to initialize in-memory test CA");
        #[cfg(not(any(test, feature = "test-ca")))]
        let mitm = webprobe_support::tls::MitmAuthority::new()
            .expect("failed to initialize local HTTPS CA");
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
            webprobe_support::tls::MitmAuthority::load_or_create(dir)?,
        ))
    }

    fn with_authority(mitm: webprobe_support::tls::MitmAuthority) -> Arc<Self> {
        let shared = Arc::new(Self {
            mitm,
            history: Default::default(),
            events: Mutex::new(Vec::new()),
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
                        webprobe_support::util::read_text_file_capped(
                            std::path::Path::new(&p),
                            webprobe_support::util::MAX_TEXT_FILE_BYTES,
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
            issues: issue_store::IssueStore::new(),
            scan: Default::default(),
            oob: Default::default(),
            rep: Default::default(),
            tasks: Mutex::new(Vec::new()),

            // AuditDefaults.json: scan_speed / scan_accuracy "normal"
            mr: Default::default(),
            scope: Mutex::new(ScopeRules::default()),
            ws: WsState::default(),
            listen: ListenState::default(),
            conn: ConnState::default(),
            intercept: InterceptState::default(),
            egress: EgressState::default(),
            session: SessionState::default(),
            ids: IdCounters::default(),
            wakeup: WakeState::default(),
            crawl: CrawlState::default(),
            scan_cfg: ScanSettings::default(),
            tool_state: ToolState::new(),
            ext_hooks: Mutex::new(Box::new(NoExtHooks)),
            ui_events: UiEvents::default(),
        });
        // A Collaborator payload belongs to the scan that embedded it, so a
        // late interaction's finding is that scan's (#1105 review).
        let scan = shared.scan.clone();
        shared.oob.set_owner_source(move || scan.owner());
        if let Some(problem) = shared.mitm.problem() {
            shared.log(problem);
        }
        shared
    }

    /// Structured, traffic-free operational event, also shown in the UI.
    pub fn event(
        &self,
        level: webprobe_support::diagnostics::Level,
        code: &'static str,
        message: &'static str,
        fields: &[webprobe_support::diagnostics::Field],
    ) {
        webprobe_support::diagnostics::emit(level, code, message, fields);
        let line = webprobe_support::diagnostics::summary(code, message, fields);
        self.log_as(
            super::event_log::type_of_level(level),
            super::event_log::source_of_code(code),
            None,
            &line,
        );
    }

    /// Legacy UI-only messages. Never forward these to an external subscriber:
    /// some callers include traffic, extension output or arbitrary error text.
    /// The scan run's current dedup sets (the ones swapped in when the
    /// latest scan run started; `Shared::new`'s until then).
    pub fn scan_dedup(&self) -> Arc<webprobe_support::dedup::ScanDedup> {
        let slot: ScanDedupSlot = self.tool_state.get_or_insert();
        Arc::clone(&slot.lock())
    }

    /// Start the next scan run on fresh dedup sets.
    pub fn reset_scan_dedup(&self) {
        let slot: ScanDedupSlot = self.tool_state.get_or_insert();
        *slot.lock() = Arc::new(webprobe_support::dedup::ScanDedup::default());
    }

    /// Streaming responses (Settings > Network > HTTP; R-06).
    pub fn streaming(&self) -> StreamingSlot {
        self.tool_state.get_or_insert()
    }

    /// The proxy's requests that are not over yet (#2398).
    pub fn open_rows(&self) -> OpenRowsSlot {
        self.tool_state.get_or_insert()
    }

    /// Passive-scan state across responses (password fields and values per
    /// host); project-scoped, cleared on project load.
    pub fn passive(&self) -> PassiveSlot {
        self.tool_state.get_or_insert()
    }

    /// The Organizer's items (shared, so extensions can add and read them).
    pub fn organizer(&self) -> OrganizerSlot {
        self.tool_state.get_or_insert()
    }

    pub fn log(&self, msg: &str) {
        self.log_as(
            super::event_log::classify_type(msg),
            super::event_log::classify_source(msg),
            None,
            msg,
        );
    }

    /// [`Shared::log`] for a line a scan task raised: the Dashboard shows it
    /// on that task's Event log.
    pub fn log_for_task(&self, task: u64, msg: &str) {
        self.log_as(
            super::event_log::classify_type(msg),
            "Scanner",
            Some(task),
            msg,
        );
    }

    fn log_as(
        &self,
        kind: super::event_log::EventType,
        source: &'static str,
        task: Option<u64>,
        msg: &str,
    ) {
        let ts = util::now_secs();
        super::event_log::push_event(self, ts, kind, source, task, msg);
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
        // #1482: a replaced project's crawl adds nothing to the opened one.
        if self.scan.fenced(None) {
            return;
        }
        self.crawl.items.extend(items);
    }

    pub fn push_history(&self, e: HistEntry) {
        // Alt-Svc is honoured only from secure origins (RFC 7838 §2.1).
        if e.https
            && let Some(value) = e
                .resp_raw
                .as_deref()
                .and_then(webprobe_support::alt_svc::header_of_response)
        {
            let origin = format!("https://{}:{}", e.host, e.port);
            self.egress
                .alt_svc
                .record(&origin, &value, std::time::Instant::now());
        }
        self.history.push(e);
        self.conn.messages.fetch_add(1, Ordering::SeqCst);
        // A front end that shows no traffic right now is not redrawn for
        // every exchange (#1692).
        if !self.wakeup.traffic_unseen.load(Ordering::Relaxed) {
            self.wake();
        }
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
    /// Every proxied exchange wakes twice (its line in the event log and its
    /// history entry), so at thousands of requests per second the front end was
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
    pub fn wake_at(&self, now: u64) {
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

    /// Wake a front end that shows traffic, unless it was woken just now, and
    /// leave the next [`Shared::wake`] as it was: a request that is over at
    /// once is still shown at once.
    pub(super) fn wake_beside(&self) {
        if self.wakeup.traffic_unseen.load(Ordering::Relaxed) {
            return;
        }
        let woken = *self.wakeup.last_ms.lock();
        if woken.is_some_and(|at| wake_clock_ms().saturating_sub(at) < WAKE_COALESCE_MS) {
            return;
        }
        let waker = self.wakeup.waker.lock().clone();
        if let Some(waker) = waker {
            waker();
        }
    }

    pub fn count_waiting(&self) -> usize {
        self.intercept.queue.lock().len()
    }

    /// The upstream route for a destination host (Settings > Network >
    /// Upstream proxy servers, then the global setting).
    pub fn upstream_for(&self, host: &str) -> webprobe_upstream::upstream::UpstreamConfig {
        webprobe_upstream::upstream::choose(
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
        // destinationIpAddress: the engine's own answer for the host the
        // exchange goes to, looked up only when an extension will see it,
        // so the extension's JVM never resolves it a second time (#1095
        // review).
        ann.destination_host = super::types::destination_ip(self, &ann.destination_host);
        let pass =
            webprobe_support::ext::run_request_hooks_annotated(&exts, svc, method, path, req, ann);
        self.collect_ext_issues(&exts, &svc.host, path);
        pass
    }

    /// The extensions' "received" proxy handlers on a request, before
    /// interception; [`Self::ext_handle_request`] runs the "to be sent" ones
    /// after it. False: dropped.
    pub fn ext_request_received(
        &self,
        svc: &webprobe_support::ext::HttpService,
        path: &str,
        req: &mut Vec<u8>,
        ann: &mut webprobe_support::ext::Annotations,
    ) -> bool {
        let exts = self.ext_hooks.lock().active_hooks();
        ann.destination_host = super::types::destination_ip(self, &ann.destination_host);
        let pass = webprobe_support::ext::run_received_hooks(&exts, svc, req, ann);
        self.collect_ext_issues(&exts, &svc.host, path);
        pass
    }

    /// Extension HTTP handlers on a message `tool` sends, as a stage of
    /// their own (the proxy listener runs them after its proxy handlers, as
    /// Burp does). False: dropped, or answered with `ann.spoofed_response`.
    pub fn ext_handle_http_request(
        &self,
        tool: &str,
        svc: &webprobe_support::ext::HttpService,
        req: &mut Vec<u8>,
        ann: &mut webprobe_support::ext::Annotations,
    ) -> bool {
        let exts = self.ext_hooks.lock().active_hooks();
        exts.is_empty() || webprobe_support::ext::run_http_request_hooks(&exts, tool, svc, req, ann)
    }

    /// The HTTP handlers on the response to `req` (they cannot drop it).
    pub fn ext_handle_http_response(
        &self,
        tool: &str,
        svc: &webprobe_support::ext::HttpService,
        req: &[u8],
        resp: &mut Vec<u8>,
        ann: &mut webprobe_support::ext::Annotations,
    ) {
        let exts = self.ext_hooks.lock().active_hooks();
        if !exts.is_empty() {
            let _ =
                webprobe_support::ext::run_http_response_hooks(&exts, tool, svc, req, resp, ann);
        }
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
        // destinationIpAddress: the engine's own answer for the host the
        // exchange goes to, looked up only when an extension will see it,
        // so the extension's JVM never resolves it a second time (#1095
        // review).
        ann.destination_host = super::types::destination_ip(self, &ann.destination_host);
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
        let issues = ext_scan_issues(exts, host, path);
        if let Some(hooks) = scan_hooks() {
            hooks.add_issues(self, issues);
        }
    }
}

/// The issues the extensions raised on a message, as scan issues. Their text
/// comes from outside, so the detail is sanitized here (#980).
fn ext_scan_issues(
    exts: &[Arc<dyn webprobe_support::ext::ProxyHooks>],
    host: &str,
    path: &str,
) -> Vec<webprobe_support::issues::ScanIssue> {
    {
        exts.iter()
            .flat_map(|e| e.take_issues())
            .map(|i| webprobe_support::issues::ScanIssue {
                base_url: None,
                insertion_point: String::new(),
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
                detail: webprobe_support::issues::untrusted_detail(&i.detail, ""),
                false_positive: false,
                confidence: match i.confidence.as_str() {
                    c @ ("Certain" | "Firm" | "Tentative") => c.to_string(),
                    _ => "Tentative".to_string(),
                },
                ts: util::now_secs(),
                evidence: Vec::new(),
                ident: String::new(),
            })
            .collect()
    }
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;
    use webprobe_support::diagnostics::{Field, Level};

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
    fn extension_issue_detail_is_sanitized() {
        struct Raises;
        impl webprobe_support::ext::ProxyHooks for Raises {
            fn extension_name(&self) -> &str {
                "raises"
            }
            fn take_issues(&self) -> Vec<webprobe_support::ext::ExtIssue> {
                vec![webprobe_support::ext::ExtIssue {
                    name: "Ext issue".into(),
                    severity: "low".into(),
                    confidence: "Firm".into(),
                    detail: "<b>ok</b><script>x()</script>".into(),
                    ..Default::default()
                }]
            }
        }
        let exts: Vec<Arc<dyn webprobe_support::ext::ProxyHooks>> = vec![Arc::new(Raises)];
        let issues = ext_scan_issues(&exts, "h", "/p");
        assert_eq!(issues.len(), 1);
        assert!(issues[0].detail.contains("<b>ok</b>"));
        assert!(
            !issues[0].detail.contains("<script"),
            "{}",
            issues[0].detail
        );
        assert!(
            issues[0]
                .detail
                .contains("&lt;script&gt;x()&lt;/script&gt;"),
            "the disallowed tags are encoded, not dropped: {}",
            issues[0].detail
        );
    }
}

crate::net::tool_slot!(
    /// The current scan run's dedup sets (swapped fresh at run start; was
    /// `Shared::scan_state`, F-15 #1309).
    ScanDedupSlot(Mutex<Arc<webprobe_support::dedup::ScanDedup>>)
);
