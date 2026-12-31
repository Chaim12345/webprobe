//! Scan configuration: which audit checks run and which insertion point
//! types they attack (Burp's scan configuration "Issues reported" and
//! "Insertion point types" sections). Everything is on by default.

/// Scanner configuration (J-01). Defaults are Shared's startup values
/// (AuditDefaults.json scan_speed / scan_accuracy "normal").
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProjectScanner {
    /// 0 fast, 1 normal, 2 thorough.
    #[serde(default = "one_u8")]
    pub speed: u8,
    /// 0 minimise false negatives, 1 normal, 2 minimise false positives.
    #[serde(default = "one_u8")]
    pub accuracy: u8,
    #[serde(default)]
    pub extra_checks: bool,
    /// AR-05: insertion points audited at once (absent: Burp's 10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrency: Option<usize>,
    /// The default resource pool's delay and back-off settings (absent:
    /// Burp's defaults).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_pool: Option<crate::resource_pool::PoolOptions>,
    /// The named resource pool a scan task is assigned to. Only a task's
    /// saved settings carry it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_name: Option<String>,
    /// Check ids switched off in the scan configuration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_checks: Vec<String>,
    /// WebProbe: the time-based probes that confirm a finding run beside the
    /// host's other requests too, not alone. The first of a payload always
    /// does (`ScanCtx::may_delay`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub parallel_timing: bool,
    /// Scans look for request smuggling and desync (#1767). Off by default:
    /// the checks can disturb other users of a server that shares its
    /// connections. "Smuggling probe" on one request does not ask for this.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub desync_checks: bool,
    /// Scans send PUT, PATCH and DELETE requests of their own. Off by
    /// default: see [`ScanConfig::write_methods`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub write_methods: bool,
    /// See [`ScanConfig::reuse_connections`]; absent: this system's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reuse_connections: Option<bool>,
    /// S-04: "Use static JavaScript analysis" (off unless turned on).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub static_js_analysis: bool,
    /// S-04: seconds of static analysis per item (absent: Burp's 30).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_js_seconds: Option<u64>,
    /// Insertion point types switched off.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_insertion_points: Vec<String>,
    /// Crawl limits (absent: Burp's defaults).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_max_depth: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_max_locations: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_robots: Option<bool>,
    /// Read API definitions the crawl finds; on unless turned off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_api_definitions: Option<bool>,
    /// Sign up for an account when there is no session; on unless turned off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_self_register: Option<bool>,
    /// Send made-up names to the login forms; on unless turned off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_login_failures: Option<bool>,
    /// The User-Agent of the crawl's requests; its own when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_user_agent: Option<String>,
    /// Let the crawled pages load what they need from other hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_other_hosts: Option<bool>,
    /// How many addresses that only comments and scripts name are asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_hidden_links: Option<usize>,
    /// Click whatever the mouse pointer shows as clickable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_pointer_elements: Option<bool>,
    /// Submit the forms the crawl finds; on unless turned off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_submit_forms: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_sitemap: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_engine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_max_minutes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_max_requests: Option<usize>,
    /// A queued scan task's excluded URL prefixes (#1027). Only a task's
    /// saved settings carry them: they belong to one scan, not the project.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crawl_exclude: Vec<String>,
    /// The origins of the call that queued a scan task (#1885), kept as
    /// `crawl_exclude` is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crawl_within: Vec<String>,
    /// R-11: Burp's scanner.issues_reported object when the issue
    /// selection is not "everything" (absent in older projects).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issues_reported: Option<serde_json::Value>,
    /// R-11: the project's scan configuration library entries (Burp JSON,
    /// unknown keys kept).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub library: Vec<ProjectLibraryConfig>,
    /// R-11: the library configurations last chosen at scan launch, in
    /// order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub library_selection: Vec<String>,
    /// R-14: BCheck definition sources loaded in the Extensions tab.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bchecks: Vec<String>,
    /// #1303: Burp's scanner.ignored_insertion_points object when a
    /// configuration replaced the built-in lists (absent: Burp's defaults).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignored_insertion_points: Option<serde_json::Value>,
    /// #1303: max_insertion_points_per_base_request when not Burp's 30.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_insertion_points: Option<usize>,
    /// Burp 2026.11's create_insertion_points_for_all_array_elements, when on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all_array_elements: bool,
    /// scanner.audit_project_option_overrides when it overrides anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_timeouts: Option<TimeoutOverrides>,
    /// crawler.crawl_project_option_overrides when it overrides anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_timeouts: Option<TimeoutOverrides>,
    /// scanner.error_handling when not Burp's defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_errors: Option<AuditErrorHandling>,
    /// crawler.error_handling when not Burp's defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_errors: Option<CrawlErrorHandling>,
    /// crawler.crawl_optimization.crawl_strategy when not "normal".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl_strategy: Option<String>,
    /// WebProbe: discover content (a quick feroxbuster-style pass) on each
    /// start URL's origin before crawling it. Off unless turned on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub crawl_discover_content: bool,
    /// WebProbe: guess hidden query parameters (Param Miner style) on the
    /// crawled pages and audit the names found. Off unless turned on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub crawl_discover_params: bool,
    /// WebProbe: extended link discovery in the static crawl (Katana
    /// style). Off unless turned on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub crawl_extended_links: bool,
    /// scanner.frequently_occurring_insertion_points when not Burp's
    /// defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frequent_points: Option<FrequentPoints>,
    /// scanner.audit_optimization's switches when not Burp's defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_optimization: Option<AuditOptimization>,
    /// Dynamic JavaScript analysis when not Burp's defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_js: Option<DynamicJs>,
    /// scanner.audit_optimization.maximum_crawl_and_audit_time, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_task_minutes: Option<u64>,
    /// scanner.audit_optimization.maintain_session, when off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintain_session: Option<bool>,
    /// scanner.modifying_parameter_locations when any move is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param_moves: Option<ParamMoves>,
    /// Stored DOM-based variants, when on (off by default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored_dom: Option<bool>,
    /// Test mailbox for the password reset flow checks, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_mailbox: Option<String>,
}

/// `scanner.javascript_analysis.use_dynamic_analysis` and
/// `max_dynamic_time_per_item` (seconds; Burp's defaults: on, 30). Dynamic
/// analysis is the DOM checks' run of the page in Chromium; 0 seconds runs
/// none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicJs {
    pub on: bool,
    pub seconds: u64,
}

impl Default for DynamicJs {
    fn default() -> Self {
        DynamicJs {
            on: true,
            seconds: 30,
        }
    }
}

impl DynamicJs {
    /// Whether the DOM checks run the page at all.
    pub fn runs(self) -> bool {
        self.on && self.seconds > 0
    }

    /// How long a probe watches a page it cannot tell to be done: WebProbe's
    /// 2.5 s, or less when the per-item time is shorter.
    pub fn watch(self) -> std::time::Duration {
        std::time::Duration::from_millis(2500).min(std::time::Duration::from_secs(self.seconds))
    }

    /// How long a loaded page is watched that still has something planned.
    pub fn longest_watch(self) -> std::time::Duration {
        std::time::Duration::from_secs(self.seconds.min(5))
    }
}

/// `scanner.error_handling` ("Handling application errors during audit"):
/// what a run does about requests that time out or fail to connect. Zero
/// turns a limit off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditErrorHandling {
    /// Consecutive failed audit checks before the rest of an insertion
    /// point's checks are skipped.
    pub skip_point_after: u64,
    /// Consecutive failed insertion points before the rest are skipped and
    /// the audit item is failed.
    pub fail_item_after: u64,
    /// Passes over the failed audit items once the others are done.
    pub follow_up_passes: u64,
    /// Consecutive failed audit items before the task pauses.
    pub pause_after_items: u64,
    /// Percentage of failed audit items before the task pauses.
    pub pause_after_percent: u64,
}

impl Default for AuditErrorHandling {
    fn default() -> Self {
        AuditErrorHandling {
            skip_point_after: 2,
            fail_item_after: 2,
            follow_up_passes: 1,
            pause_after_items: 60,
            pause_after_percent: 0,
        }
    }
}

impl AuditErrorHandling {
    const KEYS: [&'static str; 5] = [
        "consecutive_audit_check_failures_to_skip_insertion_point",
        "consecutive_insertion_point_failures_to_fail_audit_item",
        "number_of_follow_up_passes",
        "pause_task_failed_audit_item_count",
        "pause_task_failed_audit_item_percentage",
    ];

    fn slots(&mut self) -> [&mut u64; 5] {
        [
            &mut self.skip_point_after,
            &mut self.fail_item_after,
            &mut self.follow_up_passes,
            &mut self.pause_after_items,
            &mut self.pause_after_percent,
        ]
    }

    /// Burp's object over `self`: absent or non-numeric keys keep theirs.
    pub fn from_tree(mut self, v: &serde_json::Value) -> Self {
        for (k, slot) in Self::KEYS.iter().zip(self.slots()) {
            if let Some(n) = v.get(*k).and_then(serde_json::Value::as_u64) {
                *slot = n;
            }
        }
        self.pause_after_percent = self.pause_after_percent.min(100);
        self
    }

    pub fn to_tree(mut self) -> serde_json::Value {
        let mut m = serde_json::Map::new();
        for (k, slot) in Self::KEYS.iter().zip(self.slots()) {
            m.insert((*k).into(), serde_json::json!(*slot));
        }
        serde_json::Value::Object(m)
    }

    /// Whether a task with `failed` audit items, the last `in_a_row` of them
    /// one after the other, out of `done` so far, is to pause.
    pub fn pauses(self, in_a_row: u64, failed: u64, done: u64) -> bool {
        (self.pause_after_items > 0 && in_a_row >= self.pause_after_items)
            || (self.pause_after_percent > 0
                && done > 0
                && failed * 100 >= self.pause_after_percent * done)
    }
}

/// `scanner.frequently_occurring_insertion_points` ("Handling frequent
/// insertion points"): per insertion-point type, whether a point that keeps
/// coming back with the same value and has raised no issue gets a
/// lightweight audit instead of a full one. On for every type by default;
/// "Audit coverage - maximum" turns them all off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrequentPoints {
    pub url_params: bool,
    pub body_params: bool,
    pub cookies: bool,
    pub param_name: bool,
    pub http_headers: bool,
    pub entire_body: bool,
    pub url_path_filename: bool,
    pub url_path_folders: bool,
}

impl Default for FrequentPoints {
    fn default() -> Self {
        FrequentPoints {
            url_params: true,
            body_params: true,
            cookies: true,
            param_name: true,
            http_headers: true,
            entire_body: true,
            url_path_filename: true,
            url_path_folders: true,
        }
    }
}

impl FrequentPoints {
    const KEYS: [&'static str; 8] = [
        "quick_scan_url_params",
        "quick_scan_body_params",
        "quick_scan_cookies",
        "quick_scan_param_name",
        "quick_scan_http_headers",
        "quick_scan_entire_body",
        "quick_scan_url_path_filename",
        "quick_scan_url_path_folders",
    ];

    fn slots(&mut self) -> [&mut bool; 8] {
        [
            &mut self.url_params,
            &mut self.body_params,
            &mut self.cookies,
            &mut self.param_name,
            &mut self.http_headers,
            &mut self.entire_body,
            &mut self.url_path_filename,
            &mut self.url_path_folders,
        ]
    }

    pub fn from_tree(mut self, v: &serde_json::Value) -> Self {
        for (k, slot) in Self::KEYS.iter().zip(self.slots()) {
            if let Some(b) = v.get(*k).and_then(serde_json::Value::as_bool) {
                *slot = b;
            }
        }
        self
    }

    pub fn to_tree(mut self) -> serde_json::Value {
        let mut m = serde_json::Map::new();
        for (k, slot) in Self::KEYS.iter().zip(self.slots()) {
            m.insert((*k).into(), serde_json::json!(*slot));
        }
        serde_json::Value::Object(m)
    }

    /// Whether points of this kind get the lightweight audit once frequent.
    /// A nested point (a value inside a Base64 or URL-encoded value) goes
    /// by the point that carries it.
    pub fn covers(self, ip: &webprobe_support::insertion::InsertionPoint) -> bool {
        use webprobe_support::insertion::IpKind;
        if let Some(parent) = &ip.parent {
            return self.covers(parent);
        }
        match ip.kind {
            IpKind::Query => self.url_params,
            IpKind::Cookie => self.cookies,
            IpKind::Header => self.http_headers,
            IpKind::ParamName(_) => self.param_name,
            IpKind::EntireBody => self.entire_body,
            IpKind::PathFilename(_) => self.url_path_filename,
            IpKind::PathFolder(_) => self.url_path_folders,
            IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => self.body_params,
        }
    }
}

/// `scanner.audit_optimization`'s switches (scan speed and accuracy are
/// kept apart). All on by default, as in Burp.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditOptimization {
    /// "Follow redirections where necessary": checks that follow a
    /// response's same-origin redirects (stored input) do.
    pub follow_redirections: bool,
    /// "Consolidate frequently occurring passive issues": an issue found at
    /// 10 locations becomes one issue at their common path.
    pub consolidate_passive_issues: bool,
    /// "Skip checks unlikely to be effective due to insertion point's base
    /// value": file path traversal is not tried on a value holding
    /// characters a file name does not.
    pub skip_ineffective_checks: bool,
    /// The passive checks look at each page as the crawl finds it. Off: the
    /// audit begins when the whole crawl has ended.
    pub parallel_crawl_and_audit: bool,
}

impl Default for AuditOptimization {
    fn default() -> Self {
        AuditOptimization {
            follow_redirections: true,
            consolidate_passive_issues: true,
            skip_ineffective_checks: true,
            parallel_crawl_and_audit: true,
        }
    }
}

impl AuditOptimization {
    pub fn from_tree(mut self, v: &serde_json::Value) -> Self {
        let flag = |k: &str| v.get(k).and_then(serde_json::Value::as_bool);
        if let Some(b) = flag("follow_redirections") {
            self.follow_redirections = b;
        }
        if let Some(b) = flag("consolidate_passive_issues") {
            self.consolidate_passive_issues = b;
        }
        if let Some(b) = flag("skip_ineffective_checks") {
            self.skip_ineffective_checks = b;
        }
        if let Some(b) = flag("parallel_crawl_and_audit") {
            self.parallel_crawl_and_audit = b;
        }
        self
    }
}

/// Burp's example of a check unlikely to be effective: a value holding
/// characters that do not normally appear in file names gets no file path
/// traversal. Burp does not list them; WebProbe takes the characters no
/// common file system allows (`<>"|?*`) and control characters.
pub fn unlike_a_file_name(value: &str) -> bool {
    value
        .chars()
        .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*') || c.is_control())
}

/// `crawler.error_handling`: what a crawl does about requests that time
/// out. Zero turns a limit off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawlErrorHandling {
    /// Passes over the timed-out requests once the crawl is done.
    pub follow_up_passes: u64,
    /// Consecutive timed-out requests before the task pauses.
    pub pause_after_requests: u64,
    /// Percentage of timed-out requests before the task pauses.
    pub pause_after_percent: u64,
}

impl Default for CrawlErrorHandling {
    fn default() -> Self {
        CrawlErrorHandling {
            follow_up_passes: 1,
            pause_after_requests: 15,
            pause_after_percent: 0,
        }
    }
}

impl CrawlErrorHandling {
    const KEYS: [&'static str; 3] = [
        "number_of_follow_up_passes",
        "pause_task_requests_timed_out_count",
        "pause_task_requests_timed_out_percentage",
    ];

    fn slots(&mut self) -> [&mut u64; 3] {
        [
            &mut self.follow_up_passes,
            &mut self.pause_after_requests,
            &mut self.pause_after_percent,
        ]
    }

    pub fn from_tree(mut self, v: &serde_json::Value) -> Self {
        for (k, slot) in Self::KEYS.iter().zip(self.slots()) {
            if let Some(n) = v.get(*k).and_then(serde_json::Value::as_u64) {
                *slot = n;
            }
        }
        self.pause_after_percent = self.pause_after_percent.min(100);
        self
    }

    pub fn to_tree(mut self) -> serde_json::Value {
        let mut m = serde_json::Map::new();
        for (k, slot) in Self::KEYS.iter().zip(self.slots()) {
            m.insert((*k).into(), serde_json::json!(*slot));
        }
        serde_json::Value::Object(m)
    }

    /// Whether `timed_out` of `sent` requests, the last `in_a_row` of them
    /// one after the other, pause the task.
    pub fn pauses(self, in_a_row: u64, timed_out: u64, sent: u64) -> bool {
        (self.pause_after_requests > 0 && in_a_row >= self.pause_after_requests)
            || (self.pause_after_percent > 0
                && sent > 0
                && timed_out * 100 >= self.pause_after_percent * sent)
    }
}

/// A scan configuration's `*_project_option_overrides`: the task's own
/// connect and normal timeouts, in seconds (Burp's -1, here None, keeps the
/// project's; 0 is never).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normal_secs: Option<u64>,
}

impl TimeoutOverrides {
    /// Read Burp's object (`connect_timeout`, `normal_timeout`); a negative
    /// or absent value keeps the project's.
    pub fn from_tree(v: &serde_json::Value) -> Self {
        let secs = |k: &str| v.get(k).and_then(serde_json::Value::as_u64);
        TimeoutOverrides {
            connect_secs: secs("connect_timeout"),
            normal_secs: secs("normal_timeout"),
        }
    }

    pub fn to_tree(self) -> serde_json::Value {
        let n = |v: Option<u64>| v.map_or(serde_json::json!(-1), |s| serde_json::json!(s));
        serde_json::json!({
            "connect_timeout": n(self.connect_secs),
            "normal_timeout": n(self.normal_secs),
        })
    }

    pub fn is_set(self) -> bool {
        self != TimeoutOverrides::default()
    }

    /// While the guard lives, the calling thread's sends (and work handed
    /// on with its send context) use these timeouts.
    pub fn enter(self) -> crate::net::TaskTimeouts {
        crate::net::TaskTimeouts::enter(
            self.connect_secs.map(|s| s.saturating_mul(1000)),
            self.normal_secs.map(|s| s.saturating_mul(1000)),
        )
    }
}

/// One project library entry: its name and Burp's JSON for it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProjectLibraryConfig {
    pub name: String,
    pub config: serde_json::Value,
}

fn one_u8() -> u8 {
    1
}

impl Default for ProjectScanner {
    fn default() -> Self {
        Self {
            speed: 1,
            accuracy: 1,
            extra_checks: false,
            concurrency: None,
            resource_pool: None,
            pool_name: None,
            disabled_checks: Vec::new(),
            parallel_timing: false,
            desync_checks: false,
            write_methods: false,
            reuse_connections: None,
            static_js_analysis: false,
            static_js_seconds: None,
            disabled_insertion_points: Vec::new(),
            crawl_max_depth: None,
            crawl_max_locations: None,
            crawl_robots: None,
            crawl_api_definitions: None,
            crawl_self_register: None,
            crawl_login_failures: None,
            crawl_submit_forms: None,
            crawl_other_hosts: None,
            crawl_pointer_elements: None,
            crawl_hidden_links: None,
            crawl_user_agent: None,
            crawl_sitemap: None,
            crawl_engine: None,
            crawl_max_minutes: None,
            crawl_max_requests: None,
            crawl_exclude: Vec::new(),
            crawl_within: Vec::new(),
            issues_reported: None,
            library: Vec::new(),
            library_selection: Vec::new(),
            bchecks: Vec::new(),
            ignored_insertion_points: None,
            max_insertion_points: None,
            all_array_elements: false,
            audit_timeouts: None,
            crawl_timeouts: None,
            audit_errors: None,
            crawl_errors: None,
            frequent_points: None,
            audit_optimization: None,
            dynamic_js: None,
            max_task_minutes: None,
            crawl_strategy: None,
            crawl_discover_content: false,
            crawl_discover_params: false,
            crawl_extended_links: false,
            maintain_session: None,
            param_moves: None,
            stored_dom: None,
            reset_mailbox: None,
        }
    }
}

/// The live scan configuration a `Shared` carries (stored in
/// `Shared::tool_state` so net does not name this type). The returned guard
/// shares one mutex across all callers, as the old `Shared::scan_config`
/// field did.
pub fn shared_config(
    shared: &crate::net::Shared,
) -> std::sync::Arc<webprobe_support::sync::Mutex<ScanConfig>> {
    shared.tool_state.get_or_insert()
}

/// #1120: the scanner settings of the scan task running now, its own copy:
/// an edit made in Settings or the configuration editor while it runs goes
/// to the shared settings (for later tasks) and does not reach it. Each
/// running task has its own, by task id (#1428). The resource pool
/// (concurrency) is not in it: as in Burp, that can change while a task runs.
#[derive(Clone)]
pub struct RunSettings {
    pub config: std::sync::Arc<webprobe_support::sync::Mutex<ScanConfig>>,
    pub speed: u8,
    pub accuracy: u8,
    pub extra_checks: bool,
    /// The project's HTTP/2 switch when the task started: what gates its
    /// Hidden HTTP/2 check (the transport follows the live switch).
    pub http2: bool,
}

crate::net::tool_slot!(
    /// The running tasks' [`RunSettings`], by task id.
    RunningSettings(webprobe_support::sync::Mutex<std::collections::HashMap<u64, RunSettings>>)
);

fn running(shared: &crate::net::Shared) -> Option<RunSettings> {
    settings_of_run(shared, shared.scan.current_task())
}

/// What task `id` runs with, while it runs.
pub(crate) fn settings_of_run(shared: &crate::net::Shared, id: u64) -> Option<RunSettings> {
    if id == 0 {
        return None;
    }
    let slot: RunningSettings = shared.tool_state.get_or_insert();
    slot.lock().get(&id).cloned()
}

/// Freeze the settings in force now as the running task's own, until
/// [`end_run`].
pub fn begin_run(shared: &crate::net::Shared) {
    use std::sync::atomic::Ordering;
    let run = RunSettings {
        config: std::sync::Arc::new(webprobe_support::sync::Mutex::new(
            shared_config(shared).lock().clone(),
        )),
        speed: shared.scan_cfg.speed.load(Ordering::SeqCst),
        accuracy: shared.scan_cfg.accuracy.load(Ordering::SeqCst),
        extra_checks: shared.scan_cfg.extra_checks.load(Ordering::SeqCst),
        http2: shared.conn.http2.load(Ordering::SeqCst),
    };
    let slot: RunningSettings = shared.tool_state.get_or_insert();
    slot.lock().insert(shared.scan.current_task(), run);
}

/// The running task ended: scans read the shared settings again.
pub fn end_run(shared: &crate::net::Shared) {
    let slot: RunningSettings = shared.tool_state.get_or_insert();
    slot.lock().remove(&shared.scan.current_task());
}

/// The User-Agent the running scan's crawl is to send, fit for a header line;
/// empty for the crawl's own.
pub(crate) fn crawl_agent(shared: &crate::net::Shared) -> String {
    let config = run_config(shared);
    let agent = config.lock().crawl.user_agent.clone();
    let agent: String = agent.chars().filter(|c| !c.is_control()).collect();
    agent.trim().to_string()
}

/// The scan configuration a scan reads: the running task's own copy, else
/// the shared one ([`shared_config`], which Settings edits).
pub fn run_config(
    shared: &crate::net::Shared,
) -> std::sync::Arc<webprobe_support::sync::Mutex<ScanConfig>> {
    running(shared).map_or_else(|| shared_config(shared), |r| r.config)
}

/// What a scan's requests on this thread go by, put in force: the audit's
/// timeouts, until the guard is dropped, whether the run keeps its connections,
/// and what it must not request.
pub(crate) fn enter_run(shared: &crate::net::Shared) -> crate::net::TaskTimeouts {
    let config = run_config(shared);
    let config = config.lock();
    let kept = &shared.scan.run().reuse_connections;
    kept.store(
        config.reuse_connections,
        std::sync::atomic::Ordering::SeqCst,
    );
    *shared.scan.run().excluded.lock() = config.crawl.exclude.clone().into();
    config.audit_timeouts.enter()
}

/// The HTTP/2 switch as a scan reads it; see [`run_config`].
pub fn run_http2(shared: &crate::net::Shared) -> bool {
    use std::sync::atomic::Ordering;
    running(shared).map_or_else(|| shared.conn.http2.load(Ordering::SeqCst), |r| r.http2)
}

/// Audit speed a scan reads (0 fast, 1 normal, 2 thorough); see [`run_config`].
pub fn run_speed(shared: &crate::net::Shared) -> u8 {
    use std::sync::atomic::Ordering;
    running(shared).map_or_else(|| shared.scan_cfg.speed.load(Ordering::SeqCst), |r| r.speed)
}

/// Audit accuracy a scan reads; see [`run_config`].
pub fn run_accuracy(shared: &crate::net::Shared) -> u8 {
    use std::sync::atomic::Ordering;
    running(shared).map_or_else(
        || shared.scan_cfg.accuracy.load(Ordering::SeqCst),
        |r| r.accuracy,
    )
}

/// WebProbe extra checks on or off, as a scan reads it; see [`run_config`].
pub fn run_extra_checks(shared: &crate::net::Shared) -> bool {
    use std::sync::atomic::Ordering;
    running(shared).map_or_else(
        || shared.scan_cfg.extra_checks.load(Ordering::SeqCst),
        |r| r.extra_checks,
    )
}

/// Version of [`SettingsSnapshot`]'s shape. Bump when a field is added or
/// repurposed; project files keep their own format version.
pub const SETTINGS_SNAPSHOT_VERSION: u32 = 4;

/// AR-03 (F5), first slice: the settings a project save persists, captured
/// as one value. `scan` is cloned under the `shared_config` lock and the
/// `net::ScanSettings` atomics are read at capture, so a save no longer
/// reaches across `Shared` field by field (and no longer locks
/// `shared_config` twice for the scanner and HTTP sections).
#[derive(Clone, Debug)]
pub struct SettingsSnapshot {
    pub version: u32,
    pub scan: ScanConfig,
    /// `net::ScanSettings` switches (0 fast, 1 normal, 2 thorough).
    pub speed: u8,
    /// 0 minimise false negatives, 1 normal, 2 minimise false positives.
    pub accuracy: u8,
    pub extra_checks: bool,
    /// Insertion points audited at once, clamped as on the live settings.
    pub concurrency: usize,
    /// Live passive audit on/off.
    pub live_audit_enabled: bool,
    /// Extra proxy listeners (the primary listener is the live socket
    /// itself, restored from its own saved port).
    pub listeners: Vec<crate::net::ListenerSpec>,
    /// HTTP/1 keep-alive (`http.http1.enable_keep_alive`), read from its
    /// owner `net::ConnState` at capture (v3).
    pub keep_alive: bool,
    /// The HTTP/2 switch (`http.http2.enable_http2`), read from the same
    /// owner (v4).
    pub http2: bool,
}

impl SettingsSnapshot {
    /// The project HTTP options this snapshot holds.
    pub fn http(&self) -> crate::burp_config::HttpOptions {
        crate::burp_config::HttpOptions {
            http2_enabled: self.http2,
            keep_alive: self.keep_alive,
        }
    }
}

/// Capture the current settings snapshot from `shared`.
pub fn settings_snapshot(shared: &crate::net::Shared) -> SettingsSnapshot {
    use std::sync::atomic::Ordering;
    SettingsSnapshot {
        version: SETTINGS_SNAPSHOT_VERSION,
        http2: shared.conn.http2.load(Ordering::SeqCst),
        scan: shared_config(shared).lock().clone(),
        speed: shared.scan_cfg.speed.load(Ordering::SeqCst),
        accuracy: shared.scan_cfg.accuracy.load(Ordering::SeqCst),
        extra_checks: shared.scan_cfg.extra_checks.load(Ordering::SeqCst),
        concurrency: shared.scan_cfg.concurrency(),
        // Its own switch: paused task execution does not change it (#1313).
        live_audit_enabled: shared.scan_cfg.enabled.load(Ordering::SeqCst),
        listeners: crate::net::listener_specs_of(shared),
        keep_alive: keep_alive(shared),
    }
}

use std::collections::BTreeSet;

/// Burp's insertion point types, one table with the Settings label and the
/// project key (defined next to the kind vocabulary in
/// `webprobe_support::insertion`). A key is stored only when switched off,
/// so a configuration saved before a type existed loads with that type on,
/// as in Burp's defaults.
pub use webprobe_support::insertion::INSERTION_TYPES;

/// "Use nested insertion points" (AuditDefaults.json
/// scanner.misc_insertion_point_options.use_nested_insertion_points, on by
/// default), kept with the switched-off insertion types under this key.
pub const NESTED_KEY: &str = "nested";
pub const NESTED_LABEL: &str = "Use nested insertion points";

#[derive(Clone, Debug, PartialEq)]
pub struct ScanConfig {
    /// Check ids (see `scan::check_catalogue`) that do not run.
    pub disabled_checks: BTreeSet<String>,
    /// WebProbe only: time-based probes do not take the host's timing gate
    /// alone, so the host's other scan requests keep going beside them.
    /// Off by default: Burp sends nothing else to a host while a timed
    /// probe is in flight, which keeps the measurement clean on a slow or
    /// loaded target.
    pub parallel_timing: bool,
    /// Scans look for request smuggling and desync (#1767). Off by default:
    /// the checks can disturb other users of a server that shares its
    /// connections. "Smuggling probe" on one request does not ask for this.
    pub desync_checks: bool,
    /// Scans send PUT, PATCH and DELETE requests of their own: those of an
    /// API definition the crawl finds, and the check that uploads a file. Off
    /// by default, since they change or delete what is on the target. A
    /// request the user has a scan audit keeps its method either way.
    pub write_methods: bool,
    /// Scan requests go over kept connections, also when the project's
    /// keep-alive setting is off (#2162). Off by default where a kept
    /// connection cannot ask for quick acknowledgements: there each answer of
    /// some servers would wait for a delayed one.
    pub reuse_connections: bool,
    /// S-04: "Use static JavaScript analysis". Off unless the user turns
    /// it on (Burp's `use_static_analysis`); it gates every check whose id
    /// starts with [`webprobe_js_static::js_static::report::ID_PREFIX`].
    pub static_js: bool,
    /// Seconds the static analysis may spend on one item (Burp's
    /// `max_static_time_per_item`, default 30); 0 runs none.
    pub static_js_seconds: u64,
    /// Insertion point type keys (see [`INSERTION_TYPES`]) not attacked.
    pub disabled_insertion: BTreeSet<String>,
    /// Crawl limits for "Crawl and audit" scans.
    pub crawl: CrawlLimits,
    /// "Issues reported" from the scan configuration library (R-11); None
    /// runs every check, as before the library existed.
    pub issues: Option<webprobe_support::scan_filter::IssueFilter>,
    /// BCheck definition sources loaded in the Extensions tab (R-14);
    /// parsed and validated when a scan starts. Every request a loaded
    /// check sends is scope-gated to the audited origin, but a check's
    /// request count is not budget-capped: `crawl_limits.
    /// maximum_request_count` bounds the crawl, not BCheck traffic.
    pub bchecks: Vec<String>,
    /// #1303: a configuration's skip_all_tests_for_parameters list; None
    /// keeps Burp's built-in list.
    pub skip_all: Option<Vec<webprobe_support::insertion::ParamRule>>,
    /// #1303: a configuration's skip_server_side_injection_for_parameters
    /// list; None keeps Burp's built-in list.
    pub skip_server_side: Option<Vec<webprobe_support::insertion::ParamRule>>,
    /// #1303: max_insertion_points_per_base_request (Burp's default 30).
    pub max_points: usize,
    /// misc_insertion_point_options.create_insertion_points_for_all_array_elements
    /// (Burp 2026.11, off by default): every element of a JSON array gets
    /// points, not only the first five.
    pub all_array_elements: bool,
    /// scanner.audit_project_option_overrides: the audit's own timeouts.
    pub audit_timeouts: TimeoutOverrides,
    /// scanner.error_handling.
    pub audit_errors: AuditErrorHandling,
    /// scanner.frequently_occurring_insertion_points.
    pub frequent_points: FrequentPoints,
    /// scanner.audit_optimization's switches.
    pub audit_optimization: AuditOptimization,
    /// Dynamic JavaScript analysis.
    pub dynamic_js: DynamicJs,
    /// scanner.audit_optimization.maximum_crawl_and_audit_time in minutes
    /// (0: no limit, Burp's default): a crawl and audit stops when it has
    /// run this long.
    pub max_task_minutes: u64,
    /// scanner.audit_optimization.maintain_session (Burp's default on):
    /// with an application login, each crawled item is audited with the
    /// run's current session cookies, and a session lost during an item's
    /// audit is restored by logging in again and the item audited once more.
    pub maintain_session: bool,
    /// scanner.modifying_parameter_locations.
    pub param_moves: ParamMoves,
    /// WebProbe's opt-in for the stored DOM-based issue variants (off by
    /// default; roadmap review R-7). On, the DOM checks first send the
    /// audited page's GET with a random token in the audited session, so a
    /// page that later embeds it reports the "(stored DOM-based)" issue.
    /// That request can change server-side state.
    pub stored_dom: bool,
    /// WebProbe's test mailbox for the password reset flow checks (extra
    /// checks): a URL whose `{identity}` is replaced by the account a reset
    /// request names, answering with the messages mailed to it. Empty: the
    /// checks that need the mailed link do not run. They follow the link,
    /// and the reuse probe sets that account's password, so point it only
    /// at a test application's inbox.
    pub reset_mailbox: String,
}

/// Burp's crawl settings (CrawlDefaults.json): link depth, unique locations,
/// and whether robots.txt and sitemap.xml are requested.
#[derive(Clone, Debug, PartialEq)]
pub struct CrawlLimits {
    pub max_depth: usize,
    pub max_locations: usize,
    pub robots: bool,
    pub sitemap: bool,
    /// customization.parse_api_definitions: look for an OpenAPI or Swagger
    /// definition, and request and audit the operations of one the crawl
    /// finds.
    pub api_definitions: bool,
    /// login_functions.attempt_to_self_register_a_user: with no login and no
    /// session cookies given, make an account where the site has a sign-up
    /// form and crawl signed in with it.
    pub self_register: bool,
    /// login_functions.trigger_login_failures: submit login forms too, with a
    /// made-up name and password, to see what a failed login answers.
    pub login_failures: bool,
    /// customization.submit_forms: submit the forms of the pages, filled in
    /// and as they are. Off, the crawl only follows links and clicks.
    pub submit_forms: bool,
    /// customization.allow_out_of_scope_resources: the browser fetches the
    /// scripts, styles and data a page asks for from hosts that are not in
    /// scope. Burp's default is on. Here it is off, so that a scan reaches
    /// no host it was not given; the log names those that were refused.
    pub other_hosts: bool,
    /// customization.request_speculative / maximum_speculative_links: how many
    /// addresses that no link leads to, and that a comment or a script names,
    /// the crawl asks for when it has done the rest. 0 for none.
    pub hidden_links: usize,
    /// customization.allow_all_pointer_cursor_elements: the browser clicks
    /// every element the mouse pointer shows as clickable, not only controls
    /// and what a script listens for a click on. Off, as in Burp.
    pub pointer_elements: bool,
    /// customization.customize_user_agent / user_agent: the User-Agent of the
    /// crawl's requests, and so of the audit's that are made from them.
    /// Empty for the crawl's own.
    pub user_agent: String,
    /// crawl_limits.maximum_crawl_time in minutes (0: no limit).
    pub max_minutes: u64,
    /// crawl_limits.maximum_request_count (0: no limit).
    pub max_requests: usize,
    /// Headless engine for the JavaScript crawl, driven over DevTools by
    /// `crawl::browser_crawl`: "" = automatic (the WebProbe build of Obscura
    /// when installed, else Chromium), "Chromium", "Obscura"; or
    /// "Lightpanda" (rendered through `headless::js_crawl`).
    pub engine: String,
    /// "Excluded URL prefixes" of a New scan's detailed scope (#1027): a URL
    /// that starts with one of them is never requested by the crawl. A
    /// prefix starting with "/" is matched against the path on any origin.
    pub exclude: Vec<String>,
    /// The origins an agent's or API call gave for the scan it started
    /// (#1885): the crawl follows links under these only. Empty for no such
    /// limit. Like `exclude`, a scan's own.
    pub within: Vec<String>,
    /// New scan > Application login (#1154): the credentials the crawl logs
    /// in with. Like `exclude`, a scan's own; never written to a project
    /// file.
    pub login: Option<crate::crawl_login::LoginCredentials>,
    /// New scan > Session cookies (#1665): the session the scan starts in.
    /// Like `login`, never written to a project file.
    pub session_cookies: Option<crate::crawl_login::SessionCookies>,
    /// crawler.crawl_project_option_overrides: the crawl's own timeouts.
    pub timeouts: TimeoutOverrides,
    /// crawler.error_handling.
    pub errors: CrawlErrorHandling,
    /// crawler.crawl_optimization.crawl_strategy: "fastest", "faster",
    /// "normal" (Burp's default), "more complete" or "most complete".
    /// "fastest" is for static sites: no browser-driven crawl (Burp's does
    /// not follow clickables then) and no session upkeep. "more complete"
    /// and "most complete" tell pages of one path apart by parameter values
    /// ([`Self::crawl_key`]). "faster" crawls as "normal" does.
    pub strategy: String,
    /// WebProbe: brute-force common files and directories on each start
    /// URL's origin before crawling, and crawl what is found as more start
    /// URLs. Not in Burp, so off by default.
    pub discover_content: bool,
    /// WebProbe: guess hidden query parameters on crawled pages before the
    /// audit, and audit each page again with the names found. Off by
    /// default.
    pub discover_params: bool,
    /// WebProbe: the static crawl also follows srcset and data-*
    /// attributes, endpoints quoted in scripts, source maps, URLs in JSON
    /// and well-known files (Katana style). Off by default.
    pub extended_links: bool,
    /// When a crawl must stop beside its own time limit: the crawl of links
    /// that only the audit found is given one for all of them. Never saved.
    pub deadline: Option<std::time::Instant>,
}

impl Default for CrawlLimits {
    fn default() -> Self {
        // crawl_optimization.maximum_link_depth = 4,
        // crawl_limits.maximum_unique_locations = 1500,
        // customization.request_robots_txt / request_sitemap = true,
        // crawl_limits.maximum_crawl_time = 150, maximum_request_count = 0.
        Self {
            max_depth: 4,
            max_locations: 1500,
            robots: true,
            sitemap: true,
            api_definitions: true,
            self_register: true,
            login_failures: true,
            submit_forms: true,
            other_hosts: false,
            pointer_elements: false,
            hidden_links: 1000,
            user_agent: String::new(),
            max_minutes: 150,
            max_requests: 0,
            engine: String::new(),
            exclude: Vec::new(),
            within: Vec::new(),
            login: None,
            session_cookies: None,
            timeouts: TimeoutOverrides::default(),
            errors: CrawlErrorHandling::default(),
            strategy: "normal".into(),
            discover_content: false,
            discover_params: false,
            extended_links: false,
            deadline: None,
        }
    }
}

impl CrawlLimits {
    /// Whether `url` (absolute) falls under an excluded prefix. Compared
    /// without regard to case, so an exclusion errs towards leaving out.
    pub fn excluded(&self, url: &str) -> bool {
        crate::exclusions::by_prefix(&self.exclude, url, None)
    }

    /// Whether a crawl started at `started` that has made `requests`
    /// requests must stop (maximum crawl time / request count).
    pub fn exhausted(&self, started: std::time::Instant, requests: usize) -> bool {
        (self.max_minutes > 0
            && started.elapsed() >= std::time::Duration::from_secs(self.max_minutes * 60))
            || (self.max_requests > 0 && requests >= self.max_requests)
            || self.out_of_time()
    }

    /// crawl_strategy "more complete" / "most complete": Burp aims them at
    /// volatile or overloaded URLs, where one path serves different pages
    /// by its parameter values.
    pub fn overloaded_urls(&self) -> bool {
        let s = self.strategy.to_ascii_lowercase();
        s == "more complete" || s == "most complete"
    }

    /// The key the crawl files a path under: its location (path and
    /// parameter names), or with [`Self::overloaded_urls`] the path and its
    /// parameters with their values, in name order.
    pub fn crawl_key(&self, path: &str) -> String {
        if !self.overloaded_urls() {
            return webprobe_crawl::crawl::location_key(path);
        }
        match path.split_once('?') {
            Some((p, q)) => {
                let mut pairs: Vec<&str> = q.split('&').collect();
                pairs.sort_unstable();
                pairs.dedup();
                format!("{p}?{}", pairs.join("&"))
            }
            None => path.to_string(),
        }
    }

    /// crawl_strategy "fastest": a static crawl only.
    pub fn fastest(&self) -> bool {
        self.strategy.eq_ignore_ascii_case("fastest")
    }

    /// The run's crawl and audit time is up.
    pub fn out_of_time(&self) -> bool {
        self.deadline
            .is_some_and(|d| std::time::Instant::now() >= d)
    }
}

/// The default of [`ScanConfig::reuse_connections`].
const REUSE_CONNECTIONS: bool = cfg!(target_os = "linux");

impl Default for ScanConfig {
    fn default() -> Self {
        ScanConfig {
            disabled_checks: BTreeSet::new(),
            parallel_timing: false,
            desync_checks: false,
            write_methods: false,
            reuse_connections: REUSE_CONNECTIONS,
            static_js: false,
            static_js_seconds: webprobe_js_static::js_static::report::DEFAULT_SECONDS,
            disabled_insertion: BTreeSet::new(),
            crawl: CrawlLimits::default(),
            issues: None,
            bchecks: Vec::new(),
            skip_all: None,
            skip_server_side: None,
            max_points: DEFAULT_MAX_POINTS,
            all_array_elements: false,
            audit_timeouts: TimeoutOverrides::default(),
            audit_errors: AuditErrorHandling::default(),
            frequent_points: FrequentPoints::default(),
            audit_optimization: AuditOptimization::default(),
            dynamic_js: DynamicJs::default(),
            max_task_minutes: 0,
            maintain_session: true,
            param_moves: Default::default(),
            stored_dom: false,
            reset_mailbox: String::new(),
        }
    }
}

/// The checks that can disturb other users of a target
/// ([`ScanConfig::desync_checks`]).
pub const DESYNC_CHECKS: [&str; 2] = [
    "active.request-smuggling-timeout",
    "active.client-side-desync",
];

/// The checks that send a request that changes what is on the target
/// ([`ScanConfig::write_methods`]).
pub const WRITE_CHECKS: [&str; 1] = ["active.http-put-enabled"];

impl ScanConfig {
    /// The setting that keeps check `id` from running, by its name in the
    /// scan configuration.
    pub fn held_back_by(&self, id: &str) -> Option<&'static str> {
        if DESYNC_CHECKS.contains(&id) && !self.desync_checks {
            Some("Request smuggling and desync checks")
        } else if WRITE_CHECKS.contains(&id) && !self.write_methods {
            Some("Send PUT, PATCH and DELETE requests")
        } else {
            None
        }
    }

    pub fn check_enabled(&self, id: &str) -> bool {
        if id.starts_with(webprobe_js_static::js_static::report::ID_PREFIX)
            && !(self.static_js && self.static_js_seconds > 0)
        {
            return false;
        }
        if self.held_back_by(id).is_some() {
            return false;
        }
        !self.disabled_checks.contains(id)
    }

    /// Whether static JavaScript analysis is on.
    pub fn analyses_scripts(&self) -> bool {
        self.static_js && self.static_js_seconds > 0
    }

    /// The time the static JavaScript analysis may spend on one item.
    pub fn static_js_budget(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.static_js_seconds)
    }

    /// Whether checks for issue `name` run and report (see
    /// [`webprobe_support::scan_filter::filter_allows`]).
    /// Whether detection method `method` may report issue `name`.
    pub fn method_allowed(&self, name: &str, method: &str) -> bool {
        self.issues
            .as_ref()
            .is_none_or(|f| webprobe_support::scan_filter::method_allows(f, name, method))
    }

    pub fn issue_allowed(&self, name: &str, active: bool) -> bool {
        self.issues
            .as_ref()
            .is_none_or(|f| webprobe_support::scan_filter::filter_allows(f, name, active))
    }

    pub fn insertion_enabled(&self, key: &str) -> bool {
        !self.disabled_insertion.contains(key)
    }

    /// Whether server-side injection checks leave `p` alone under this
    /// configuration's list (Burp's built-in one unless replaced).
    pub fn skips_server_side(&self, p: &webprobe_support::insertion::InsertionPoint) -> bool {
        p.skips_server_side_with(self.skip_server_side.as_deref())
    }

    /// Burp's scanner.ignored_insertion_points object for the lists this
    /// configuration replaced; None when both are Burp's built-in ones.
    pub fn ignored_tree(&self) -> Option<serde_json::Value> {
        if self.skip_all.is_none() && self.skip_server_side.is_none() {
            return None;
        }
        let list = |l: &Option<Vec<webprobe_support::insertion::ParamRule>>| {
            l.as_ref()
                .map(|v| serde_json::Value::Array(v.iter().map(|r| r.to_json()).collect()))
        };
        let mut m = serde_json::Map::new();
        if let Some(v) = list(&self.skip_all) {
            m.insert("skip_all_tests_for_parameters".into(), v);
        }
        if let Some(v) = list(&self.skip_server_side) {
            m.insert("skip_server_side_injection_for_parameters".into(), v);
        }
        Some(serde_json::Value::Object(m))
    }

    /// Set the lists a Burp scanner.ignored_insertion_points object names.
    pub fn set_ignored_tree(&mut self, tree: &serde_json::Value) {
        use webprobe_support::insertion::ParamRule;
        if let Some(v) = tree.get("skip_all_tests_for_parameters") {
            self.skip_all = ParamRule::list_from_json(v);
        }
        if let Some(v) = tree.get("skip_server_side_injection_for_parameters") {
            self.skip_server_side = ParamRule::list_from_json(v);
        }
    }
}

impl ScanConfig {
    /// The configuration a project file holds. Ids and keys are kept as
    /// saved (unknown ones are harmless: nothing asks for them), so a check
    /// or insertion type added later loads switched on; crawl limits out of
    /// range are clamped (depth 1..=50, locations 1..=100000) and missing
    /// ones take Burp's defaults.
    pub fn from_saved(s: &ProjectScanner) -> Self {
        let d = CrawlLimits::default();
        ScanConfig {
            disabled_checks: s.disabled_checks.iter().cloned().collect(),
            parallel_timing: s.parallel_timing,
            desync_checks: s.desync_checks,
            write_methods: s.write_methods,
            reuse_connections: s.reuse_connections.unwrap_or(REUSE_CONNECTIONS),
            static_js: s.static_js_analysis,
            static_js_seconds: s
                .static_js_seconds
                .unwrap_or(webprobe_js_static::js_static::report::DEFAULT_SECONDS)
                .min(MAX_STATIC_JS_SECONDS),
            disabled_insertion: s.disabled_insertion_points.iter().cloned().collect(),
            crawl: CrawlLimits {
                max_depth: s.crawl_max_depth.unwrap_or(d.max_depth).clamp(1, 50),
                max_locations: s
                    .crawl_max_locations
                    .unwrap_or(d.max_locations)
                    .clamp(1, 100_000),
                robots: s.crawl_robots.unwrap_or(d.robots),
                sitemap: s.crawl_sitemap.unwrap_or(d.sitemap),
                api_definitions: s.crawl_api_definitions.unwrap_or(d.api_definitions),
                self_register: s.crawl_self_register.unwrap_or(d.self_register),
                login_failures: s.crawl_login_failures.unwrap_or(d.login_failures),
                submit_forms: s.crawl_submit_forms.unwrap_or(d.submit_forms),
                other_hosts: s.crawl_other_hosts.unwrap_or(d.other_hosts),
                hidden_links: s.crawl_hidden_links.unwrap_or(d.hidden_links).min(100_000),
                pointer_elements: s.crawl_pointer_elements.unwrap_or(d.pointer_elements),
                user_agent: s.crawl_user_agent.clone().unwrap_or_default(),
                max_minutes: s.crawl_max_minutes.unwrap_or(d.max_minutes),
                max_requests: s.crawl_max_requests.unwrap_or(d.max_requests),
                engine: s.crawl_engine.clone().unwrap_or_default(),
                exclude: s.crawl_exclude.clone(),
                within: s.crawl_within.clone(),
                login: None,
                session_cookies: None,
                timeouts: s.crawl_timeouts.unwrap_or_default(),
                errors: s.crawl_errors.unwrap_or_default(),
                strategy: s.crawl_strategy.clone().unwrap_or_else(|| "normal".into()),
                discover_content: s.crawl_discover_content,
                discover_params: s.crawl_discover_params,
                extended_links: s.crawl_extended_links,
                deadline: None,
            },
            issues: s.issues_reported.as_ref().and_then(|ir| {
                webprobe_support::scan_filter::IssueFilter::from_tree(
                    &serde_json::json!({"scanner": {"issues_reported": ir}}),
                )
            }),
            bchecks: s.bchecks.clone(),
            skip_all: None,
            skip_server_side: None,
            max_points: s
                .max_insertion_points
                .unwrap_or(DEFAULT_MAX_POINTS)
                .clamp(1, MAX_POINTS_CEILING),
            all_array_elements: s.all_array_elements,
            audit_timeouts: s.audit_timeouts.unwrap_or_default(),
            audit_errors: s.audit_errors.unwrap_or_default(),
            frequent_points: s.frequent_points.unwrap_or_default(),
            audit_optimization: s.audit_optimization.unwrap_or_default(),
            dynamic_js: s.dynamic_js.unwrap_or_default(),
            max_task_minutes: s.max_task_minutes.unwrap_or(0),
            maintain_session: s.maintain_session.unwrap_or(true),
            param_moves: s.param_moves.unwrap_or_default(),
            stored_dom: s.stored_dom.unwrap_or(false),
            reset_mailbox: s.reset_mailbox.clone().unwrap_or_default(),
        }
        .with_ignored(s.ignored_insertion_points.as_ref())
    }

    fn with_ignored(mut self, tree: Option<&serde_json::Value>) -> Self {
        if let Some(t) = tree {
            self.set_ignored_tree(t);
        }
        self
    }

    /// Write this configuration into a project's scanner section.
    pub fn save_into(&self, s: &mut ProjectScanner) {
        s.disabled_checks = self.disabled_checks.iter().cloned().collect();
        s.parallel_timing = self.parallel_timing;
        s.desync_checks = self.desync_checks;
        s.write_methods = self.write_methods;
        s.reuse_connections = Some(self.reuse_connections).filter(|on| *on != REUSE_CONNECTIONS);
        s.static_js_analysis = self.static_js;
        s.static_js_seconds = Some(self.static_js_seconds)
            .filter(|n| *n != webprobe_js_static::js_static::report::DEFAULT_SECONDS);
        s.disabled_insertion_points = self.disabled_insertion.iter().cloned().collect();
        s.crawl_max_depth = Some(self.crawl.max_depth);
        s.crawl_max_locations = Some(self.crawl.max_locations);
        s.crawl_robots = Some(self.crawl.robots);
        s.crawl_sitemap = Some(self.crawl.sitemap);
        s.crawl_api_definitions = Some(self.crawl.api_definitions).filter(|on| !on);
        s.crawl_self_register = Some(self.crawl.self_register).filter(|on| !on);
        s.crawl_login_failures = Some(self.crawl.login_failures).filter(|on| !on);
        s.crawl_submit_forms = Some(self.crawl.submit_forms).filter(|on| !on);
        s.crawl_other_hosts = Some(self.crawl.other_hosts).filter(|on| *on);
        let usual = CrawlLimits::default().hidden_links;
        s.crawl_hidden_links = Some(self.crawl.hidden_links).filter(|n| *n != usual);
        s.crawl_pointer_elements = Some(self.crawl.pointer_elements).filter(|on| *on);
        s.crawl_user_agent = Some(self.crawl.user_agent.clone()).filter(|a| !a.is_empty());
        s.crawl_engine = Some(self.crawl.engine.clone()).filter(|e| !e.is_empty());
        s.crawl_max_minutes = Some(self.crawl.max_minutes);
        s.crawl_max_requests = Some(self.crawl.max_requests);
        s.bchecks = self.bchecks.clone();
        s.ignored_insertion_points = self.ignored_tree();
        s.max_insertion_points = Some(self.max_points).filter(|n| *n != DEFAULT_MAX_POINTS);
        s.all_array_elements = self.all_array_elements;
        s.audit_timeouts = Some(self.audit_timeouts).filter(|t| t.is_set());
        s.crawl_timeouts = Some(self.crawl.timeouts).filter(|t| t.is_set());
        s.audit_errors = Some(self.audit_errors).filter(|e| *e != AuditErrorHandling::default());
        s.crawl_errors = Some(self.crawl.errors).filter(|e| *e != CrawlErrorHandling::default());
        s.crawl_strategy = Some(self.crawl.strategy.clone()).filter(|v| v != "normal");
        s.crawl_discover_content = self.crawl.discover_content;
        s.crawl_discover_params = self.crawl.discover_params;
        s.crawl_extended_links = self.crawl.extended_links;
        s.frequent_points = Some(self.frequent_points).filter(|f| *f != FrequentPoints::default());
        s.audit_optimization =
            Some(self.audit_optimization).filter(|o| *o != AuditOptimization::default());
        s.dynamic_js = Some(self.dynamic_js).filter(|d| *d != DynamicJs::default());
        s.max_task_minutes = Some(self.max_task_minutes).filter(|m| *m > 0);
        s.maintain_session = Some(self.maintain_session).filter(|m| !*m);
        s.param_moves = Some(self.param_moves).filter(|m| m.any());
        s.stored_dom = Some(self.stored_dom).filter(|on| *on);
        s.reset_mailbox = Some(self.reset_mailbox.clone()).filter(|m| !m.trim().is_empty());
        s.issues_reported = self.issues.as_ref().and_then(|_| {
            webprobe_support::scan_filter::get_path(
                &config_to_tree(self, 1, 1),
                "scanner.issues_reported",
            )
            .cloned()
        });
    }
}

/// AuditDefaults.json misc_insertion_point_options.max_insertion_points_per_base_request.
pub const DEFAULT_MAX_POINTS: usize = 30;

/// The most insertion points per base request a setting may ask for
/// (Burp's own field accepts up to 9999; its "Audit coverage - maximum"
/// asks for 999).
pub const MAX_POINTS_CEILING: usize = 9999;

/// The longest static analysis time per item a setting may ask for: an
/// hour (Burp's largest built-in value is 600).
pub const MAX_STATIC_JS_SECONDS: u64 = 3600;

pub const SPEEDS: [&str; 3] = ["fast", "normal", "thorough"];
pub const ACCURACIES: [&str; 3] = [
    "minimise_false_negatives",
    "normal",
    "minimise_false_positives",
];

/// The scan settings WebProbe runs with, as Burp JSON: what a library
/// configuration is overlaid onto (Burp loads a configuration onto the
/// settings being edited) and what "Save" writes.
pub fn config_to_tree(c: &ScanConfig, speed: u8, accuracy: u8) -> serde_json::Value {
    let f = c
        .issues
        .clone()
        .unwrap_or(webprobe_support::scan_filter::IssueFilter {
            types_on: webprobe_support::scan_filter::CAT_PASSIVE
                | webprobe_support::scan_filter::CAT_ACTIVE
                | webprobe_support::scan_filter::CAT_JAVASCRIPT,
            selected: None,
            only_selected: false,
            methods_off: Default::default(),
        });
    let mut ipt = serde_json::Map::new();
    for t in &INSERTION_TYPES {
        ipt.insert(
            t.burp.into(),
            serde_json::Value::Bool(c.insertion_enabled(t.key)),
        );
    }
    let selected: Vec<serde_json::Value> = f
        .selected
        .iter()
        .flatten()
        .map(|(id, on)| {
            let off: Vec<serde_json::Value> = f
                .methods_off
                .iter()
                .filter(|(t, _)| t == id)
                .map(|(_, m)| serde_json::json!({"enabled": false, "name": m}))
                .collect();
            serde_json::json!({"detection_methods": off, "enabled": on, "type_index": format!("0x{id:08x}")})
        })
        .collect();
    let mut tree = serde_json::json!({
        "crawler": {
            "crawl_limits": {
                "maximum_crawl_time": c.crawl.max_minutes,
                "maximum_request_count": c.crawl.max_requests,
                "maximum_unique_locations": c.crawl.max_locations,
            },
            "crawl_optimization": {
                "maximum_link_depth": c.crawl.max_depth,
                "crawl_strategy": c.crawl.strategy,
            },
            "customization": {
                "request_robots_txt": c.crawl.robots,
                "request_sitemap": c.crawl.sitemap,
                "parse_api_definitions": c.crawl.api_definitions,
                "submit_forms": c.crawl.submit_forms,
                "allow_out_of_scope_resources": c.crawl.other_hosts,
                "allow_all_pointer_cursor_elements": c.crawl.pointer_elements,
                "request_speculative": c.crawl.hidden_links > 0,
                "maximum_speculative_links": c.crawl.hidden_links,
                "customize_user_agent": !c.crawl.user_agent.is_empty(),
                "user_agent": c.crawl.user_agent,
            },
            "login_functions": {
                "attempt_to_self_register_a_user": c.crawl.self_register,
                "trigger_login_failures": c.crawl.login_failures,
            },
            "crawl_project_option_overrides": c.crawl.timeouts.to_tree(),
            "error_handling": c.crawl.errors.to_tree(),
        },
        "scanner": {
            "audit_optimization": {
                "scan_speed": SPEEDS[speed.min(2) as usize],
                "scan_accuracy": ACCURACIES[accuracy.min(2) as usize],
                "follow_redirections": c.audit_optimization.follow_redirections,
                "consolidate_passive_issues": c.audit_optimization.consolidate_passive_issues,
                "skip_ineffective_checks": c.audit_optimization.skip_ineffective_checks,
                "parallel_crawl_and_audit": c.audit_optimization.parallel_crawl_and_audit,
                "maximum_crawl_and_audit_time": c.max_task_minutes,
                "maintain_session": c.maintain_session,
            },
            "audit_project_option_overrides": c.audit_timeouts.to_tree(),
            "error_handling": c.audit_errors.to_tree(),
            "frequently_occurring_insertion_points": c.frequent_points.to_tree(),
            "modifying_parameter_locations": c.param_moves.to_tree(),
            "issues_reported": {
                "scan_type_passive": f.types_on & webprobe_support::scan_filter::CAT_PASSIVE != 0,
                "scan_type_light_active": f.types_on & webprobe_support::scan_filter::CAT_LIGHT != 0,
                "scan_type_medium_active": f.types_on & webprobe_support::scan_filter::CAT_MEDIUM != 0,
                "scan_type_intrusive_active": f.types_on & webprobe_support::scan_filter::CAT_INTRUSIVE != 0,
                "scan_type_javascript_analysis": f.types_on & webprobe_support::scan_filter::CAT_JAVASCRIPT != 0,
                "select_individual_issues": f.selected.is_some(),
                "scan_only_selected_issues": f.only_selected,
                "selected_issues": selected,
            },
            "javascript_analysis": {
                "use_static_analysis": c.static_js,
                "max_static_time_per_item": c.static_js_seconds,
                "use_dynamic_analysis": c.dynamic_js.on,
                "max_dynamic_time_per_item": c.dynamic_js.seconds,
            },
            "insertion_point_types": serde_json::Value::Object(ipt),
            "misc_insertion_point_options": {
                "use_nested_insertion_points": c.insertion_enabled(NESTED_KEY),
                "max_insertion_points_per_base_request": c.max_points,
                "create_insertion_points_for_all_array_elements": c.all_array_elements,
            },
        },
    });
    if let Some(ignored) = c.ignored_tree()
        && let Some(scanner) = tree
            .get_mut("scanner")
            .and_then(serde_json::Value::as_object_mut)
    {
        scanner.insert("ignored_insertion_points".into(), ignored);
    }
    tree
}

// scanner.modifying_parameter_locations (see `scan::moved_params`).
/// The six moves, Burp's keys, all off by default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ParamMoves {
    pub url_to_body: bool,
    pub url_to_cookie: bool,
    pub body_to_url: bool,
    pub body_to_cookie: bool,
    pub cookie_to_url: bool,
    pub cookie_to_body: bool,
}

/// Where a parameter sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Url,
    Body,
    Cookie,
}

impl Place {
    /// Whether an insertion point of `kind` is a parameter in this place.
    pub fn holds(self, kind: &webprobe_support::insertion::IpKind) -> bool {
        matches!(
            (self, kind),
            (Place::Url, webprobe_support::insertion::IpKind::Query)
                | (Place::Body, webprobe_support::insertion::IpKind::Body)
                | (Place::Cookie, webprobe_support::insertion::IpKind::Cookie)
        )
    }
}

impl ParamMoves {
    pub const KEYS: [&'static str; 6] = [
        "url_to_body",
        "url_to_cookie",
        "body_to_url",
        "body_to_cookie",
        "cookie_to_url",
        "cookie_to_body",
    ];

    fn slots(&mut self) -> [&mut bool; 6] {
        [
            &mut self.url_to_body,
            &mut self.url_to_cookie,
            &mut self.body_to_url,
            &mut self.body_to_cookie,
            &mut self.cookie_to_url,
            &mut self.cookie_to_body,
        ]
    }

    pub fn from_tree(mut self, v: &serde_json::Value) -> Self {
        for (k, slot) in Self::KEYS.iter().zip(self.slots()) {
            if let Some(b) = v.get(*k).and_then(serde_json::Value::as_bool) {
                *slot = b;
            }
        }
        self
    }

    pub fn to_tree(mut self) -> serde_json::Value {
        let mut m = serde_json::Map::new();
        for (k, slot) in Self::KEYS.iter().zip(self.slots()) {
            m.insert((*k).into(), serde_json::json!(*slot));
        }
        serde_json::Value::Object(m)
    }

    pub fn any(self) -> bool {
        self != ParamMoves::default()
    }

    /// The moves that are on, as (from, to).
    pub fn enabled(self) -> Vec<(Place, Place)> {
        [
            (self.url_to_body, Place::Url, Place::Body),
            (self.url_to_cookie, Place::Url, Place::Cookie),
            (self.body_to_url, Place::Body, Place::Url),
            (self.body_to_cookie, Place::Body, Place::Cookie),
            (self.cookie_to_url, Place::Cookie, Place::Url),
            (self.cookie_to_body, Place::Cookie, Place::Body),
        ]
        .into_iter()
        .filter_map(|(on, a, b)| on.then_some((a, b)))
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ProjectScanner;

    /// Burp's `scanner.error_handling` keys and defaults; zero turns a
    /// pause limit off, and a percentage caps at 100.
    #[test]
    fn audit_error_handling_reads_burps_keys_and_pauses() {
        let d = AuditErrorHandling::default();
        assert_eq!(AuditErrorHandling::default().from_tree(&d.to_tree()), d);
        let e = d.from_tree(&serde_json::json!({
            "consecutive_audit_check_failures_to_skip_insertion_point": 3,
            "consecutive_insertion_point_failures_to_fail_audit_item": 0,
            "number_of_follow_up_passes": 2,
            "pause_task_failed_audit_item_count": 0,
            "pause_task_failed_audit_item_percentage": 250,
            "unknown": 9,
        }));
        assert_eq!(
            (e.skip_point_after, e.fail_item_after, e.follow_up_passes),
            (3, 0, 2)
        );
        assert_eq!(e.pause_after_percent, 100);
        assert!(d.pauses(60, 60, 100));
        assert!(!d.pauses(59, 90, 100), "the percentage is off by default");
        let pct = AuditErrorHandling {
            pause_after_items: 0,
            pause_after_percent: 25,
            ..d
        };
        assert!(!pct.pauses(1000, 24, 100));
        assert!(pct.pauses(0, 25, 100));
        assert!(!pct.pauses(0, 0, 0));
    }

    /// Burp's `scanner.frequently_occurring_insertion_points` keys; every
    /// type is on by default, and a nested point goes by its carrier.
    #[test]
    fn frequent_points_read_burps_keys_and_cover_by_type() {
        use webprobe_support::insertion::{InsertionPoint, IpKind};
        let d = FrequentPoints::default();
        assert_eq!(FrequentPoints::default().from_tree(&d.to_tree()), d);
        let f = d.from_tree(&serde_json::json!({
            "quick_scan_cookies": false,
            "quick_scan_url_params": false,
        }));
        let cookie = InsertionPoint::new(IpKind::Cookie, "sid", "1");
        let query = InsertionPoint::new(IpKind::Query, "q", "1");
        let header = InsertionPoint::new(IpKind::Header, "Referer", "x");
        assert!(d.covers(&cookie) && d.covers(&query));
        assert!(!f.covers(&cookie) && !f.covers(&query) && f.covers(&header));
        let mut nested = InsertionPoint::new(IpKind::Json(vec!["a".into()]), "a", "1");
        nested.parent = Some(Box::new(cookie));
        assert!(!f.covers(&nested), "a value inside a cookie is a cookie");
        let all_off = d.from_tree(&serde_json::json!({
            "quick_scan_body_params": false, "quick_scan_cookies": false,
            "quick_scan_entire_body": false, "quick_scan_http_headers": false,
            "quick_scan_param_name": false, "quick_scan_url_params": false,
            "quick_scan_url_path_filename": false, "quick_scan_url_path_folders": false,
        }));
        assert!(!all_off.covers(&header));
        let mut s = ProjectScanner::default();
        let c = ScanConfig {
            frequent_points: all_off,
            ..Default::default()
        };
        c.save_into(&mut s);
        assert_eq!(ScanConfig::from_saved(&s).frequent_points, all_off);
        ScanConfig::default().save_into(&mut s);
        assert_eq!(s.frequent_points, None, "the default is not stored");
    }

    #[test]
    fn audit_optimization_reads_burps_switches() {
        let d = AuditOptimization::default();
        assert!(d.follow_redirections && d.consolidate_passive_issues && d.skip_ineffective_checks);
        let o = d.from_tree(&serde_json::json!({
            "consolidate_passive_issues": false,
            "skip_ineffective_checks": false,
            "scan_speed": "thorough",
        }));
        assert!(
            o.follow_redirections && !o.consolidate_passive_issues && !o.skip_ineffective_checks
        );
        let c = ScanConfig {
            audit_optimization: o,
            ..Default::default()
        };
        let tree = config_to_tree(&c, 2, 1);
        assert_eq!(
            AuditOptimization::default().from_tree(&tree["scanner"]["audit_optimization"]),
            o
        );
        assert!(unlike_a_file_name("a|b") && unlike_a_file_name("<x>"));
        assert!(!unlike_a_file_name("../etc/passwd") && !unlike_a_file_name("my file.txt"));
    }

    #[test]
    fn crawl_error_handling_reads_burps_keys_and_pauses() {
        let d = CrawlErrorHandling::default();
        assert_eq!((d.follow_up_passes, d.pause_after_requests), (1, 15));
        assert_eq!(CrawlErrorHandling::default().from_tree(&d.to_tree()), d);
        let e = d.from_tree(&serde_json::json!({
            "number_of_follow_up_passes": 0,
            "pause_task_requests_timed_out_count": 0,
            "pause_task_requests_timed_out_percentage": 50,
        }));
        assert_eq!(
            e,
            CrawlErrorHandling {
                follow_up_passes: 0,
                pause_after_requests: 0,
                pause_after_percent: 50
            }
        );
        assert!(d.pauses(15, 15, 15));
        assert!(!d.pauses(14, 14, 14));
        assert!(e.pauses(0, 5, 10));
        assert!(!e.pauses(100, 4, 10));
    }

    #[test]
    fn http2_is_on_until_the_project_turns_it_off() {
        let shared = crate::net::Shared::new();
        assert!(http_options(&shared).http2_enabled, "Burp's default is on");
        let mut http = http_options(&shared);
        http.http2_enabled = false;
        apply_http_options(&shared, &http);
        assert!(!http_options(&shared).http2_enabled);
        assert!(!run_http2(&shared), "a scan outside a task reads it too");
    }

    /// #1027: path prefixes match on any host, URL prefixes on theirs;
    /// blank lines exclude nothing.
    #[test]
    fn excluded_prefixes_match_paths_and_urls() {
        let c = CrawlLimits {
            exclude: vec![
                "/admin".into(),
                "https://lab.local/private".into(),
                "  ".into(),
            ],
            ..Default::default()
        };
        assert!(c.excluded("http://a.test/admin/x"));
        assert!(c.excluded("https://LAB.local/Private/1"));
        assert!(!c.excluded("http://lab.local/private/1"));
        assert!(!c.excluded("http://a.test/"));
        assert!(!CrawlLimits::default().excluded("http://a.test/admin"));
    }

    /// #1767: they run only when asked for, and an older project that says
    /// nothing about them has them off.
    #[test]
    fn a_scan_looks_for_desync_only_when_told_to() {
        let mut c = ScanConfig::from_saved(&ProjectScanner::default());
        for id in DESYNC_CHECKS {
            assert!(!c.check_enabled(id), "{id}");
        }
        assert!(c.check_enabled("active.csrf"));
        c.desync_checks = true;
        assert!(c.check_enabled(DESYNC_CHECKS[0]) && c.check_enabled(DESYNC_CHECKS[1]));
        c.disabled_checks.insert(DESYNC_CHECKS[1].into());
        assert!(!c.check_enabled(DESYNC_CHECKS[1]));
    }

    #[test]
    fn a_scan_writes_to_the_target_only_when_told_to() {
        let mut c = ScanConfig::from_saved(&ProjectScanner::default());
        assert!(!c.check_enabled(WRITE_CHECKS[0]));
        c.write_methods = true;
        assert!(c.check_enabled(WRITE_CHECKS[0]));
        assert!(
            !c.check_enabled(DESYNC_CHECKS[0]),
            "that has its own switch"
        );
    }

    #[test]
    fn round_trips_through_a_project_file() {
        let mut c = ScanConfig::default();
        c.disabled_checks.insert("passive.ssn-disclosed".into());
        c.parallel_timing = true;
        c.desync_checks = true;
        c.write_methods = true;
        c.reuse_connections = !REUSE_CONNECTIONS;
        c.disabled_insertion.insert("header".into());
        c.disabled_insertion.insert(NESTED_KEY.into());
        c.crawl = CrawlLimits {
            max_depth: 7,
            max_locations: 200,
            robots: false,
            sitemap: true,
            api_definitions: false,
            self_register: false,
            login_failures: false,
            submit_forms: false,
            other_hosts: true,
            pointer_elements: true,
            hidden_links: 7,
            user_agent: "Acme test".into(),
            max_minutes: 10,
            max_requests: 500,
            engine: "Lightpanda".into(),
            exclude: Vec::new(),
            within: Vec::new(),
            login: None,
            session_cookies: None,
            timeouts: TimeoutOverrides {
                connect_secs: Some(10),
                normal_secs: None,
            },
            errors: CrawlErrorHandling {
                follow_up_passes: 0,
                pause_after_requests: 30,
                pause_after_percent: 0,
            },
            strategy: "fastest".into(),
            discover_content: true,
            discover_params: true,
            extended_links: true,
            deadline: None,
        };
        c.max_task_minutes = 15;
        c.audit_errors.pause_after_items = 0;
        c.audit_timeouts = TimeoutOverrides {
            connect_secs: Some(10),
            normal_secs: Some(0),
        };
        let mut saved = ProjectScanner::default();
        c.save_into(&mut saved);
        let json = serde_json::to_string(&saved).unwrap();
        let back: ProjectScanner = serde_json::from_str(&json).unwrap();
        assert_eq!(ScanConfig::from_saved(&back), c);
    }

    #[test]
    fn old_and_odd_files_load_with_defaults_and_clamps() {
        // A file from before crawl limits and insertion switches existed.
        let old: ProjectScanner = serde_json::from_str(
            r#"{"speed":1,"accuracy":1,"extra_checks":false,"disabled_checks":["active.csrf"]}"#,
        )
        .unwrap();
        let c = ScanConfig::from_saved(&old);
        assert_eq!(c.crawl, CrawlLimits::default());
        assert!(!c.check_enabled("active.csrf"));
        assert!(
            c.check_enabled("passive.vulnerable-js-dependency"),
            "checks added later load on"
        );
        assert!(
            INSERTION_TYPES.iter().all(|t| c.insertion_enabled(t.key))
                && c.insertion_enabled(NESTED_KEY)
        );
        let odd = ProjectScanner {
            crawl_max_depth: Some(0),
            crawl_max_locations: Some(10_000_000),
            crawl_engine: Some(String::new()),
            ..ProjectScanner::default()
        };
        let c = ScanConfig::from_saved(&odd);
        assert_eq!(
            (
                c.crawl.max_depth,
                c.crawl.max_locations,
                c.crawl.engine.as_str()
            ),
            (1, 100_000, "")
        );
        let mut back = ProjectScanner::default();
        c.save_into(&mut back);
        assert_eq!(back.crawl_engine, None, "the default engine is not written");
    }

    #[test]
    fn bchecks_round_trip_and_stay_optional_in_the_file() {
        // Loaded BCheck sources survive a project save/load cycle.
        let c = ScanConfig {
            bchecks: vec![
                "metadata:\n  language: v2-beta\n  name: check-a\n".to_string(),
                "metadata:\n  language: v2-beta\n  name: check-b\n".to_string(),
            ],
            ..Default::default()
        };
        let mut saved = ProjectScanner::default();
        c.save_into(&mut saved);
        let json = serde_json::to_string(&saved).unwrap();
        let back: ProjectScanner = serde_json::from_str(&json).unwrap();
        assert_eq!(ScanConfig::from_saved(&back).bchecks, c.bchecks);

        // Empty bchecks are skipped in the JSON, and a file without the
        // key (a project from before R-14) loads with none.
        let mut saved = ProjectScanner::default();
        ScanConfig::default().save_into(&mut saved);
        let json = serde_json::to_string(&saved).unwrap();
        assert!(!json.contains("bchecks"), "empty bchecks are not written");
        let old: ProjectScanner = serde_json::from_str(&json).unwrap();
        assert!(ScanConfig::from_saved(&old).bchecks.is_empty());
    }
}

#[cfg(test)]
mod concurrency_setting_tests {
    use super::ProjectScanner;

    /// AR-05: the setting is absent from older projects and from projects
    /// that keep the default; a chosen value survives a save and a load.
    /// #1120: a running task reads its own settings; an edit made while it
    /// runs reaches the shared settings (later tasks), not the task.
    #[test]
    fn a_running_task_keeps_its_own_settings() {
        use crate::scan_config::{
            begin_run, end_run, run_accuracy, run_config, run_extra_checks, run_speed,
            shared_config,
        };
        use std::sync::atomic::Ordering;
        let shared = crate::net::Shared::in_memory();
        // #1428: a task's settings belong to its run.
        let _in_task = crate::net::enter_task_run(shared.scan.open_task_run(5));
        shared.scan_cfg.speed.store(0, Ordering::SeqCst);
        shared.scan_cfg.accuracy.store(0, Ordering::SeqCst);
        shared.scan_cfg.extra_checks.store(false, Ordering::SeqCst);
        shared_config(&shared).lock().static_js = true;
        begin_run(&shared);
        shared.scan_cfg.speed.store(2, Ordering::SeqCst);
        shared.scan_cfg.accuracy.store(2, Ordering::SeqCst);
        shared.scan_cfg.extra_checks.store(true, Ordering::SeqCst);
        shared_config(&shared).lock().static_js = false;
        assert_eq!(run_speed(&shared), 0);
        assert_eq!(run_accuracy(&shared), 0);
        assert!(!run_extra_checks(&shared));
        assert!(
            run_config(&shared).lock().static_js,
            "the edit waits for later tasks"
        );
        assert!(!shared_config(&shared).lock().static_js, "the edit is kept");
        end_run(&shared);
        assert_eq!(run_speed(&shared), 2);
        assert_eq!(run_accuracy(&shared), 2);
        assert!(run_extra_checks(&shared));
        assert!(!run_config(&shared).lock().static_js);
    }

    /// AR-03: one snapshot carries the scan config (with the HTTP
    /// options) and the ScanSettings switches, and `http_options`
    /// reads back exactly what `apply_http_options` put in force.
    #[test]
    fn settings_snapshot_carries_http_and_scan_switches() {
        let shared = crate::net::Shared::in_memory();
        let http = crate::burp_config::HttpOptions {
            http2_enabled: false,
            keep_alive: true,
        };
        crate::scan_config::apply_http_options(&shared, &http);
        shared
            .scan_cfg
            .speed
            .store(2, std::sync::atomic::Ordering::SeqCst);
        shared
            .scan_cfg
            .concurrency
            .store(5, std::sync::atomic::Ordering::SeqCst);
        let snapshot = crate::scan_config::settings_snapshot(&shared);
        assert_eq!(
            snapshot.version,
            crate::scan_config::SETTINGS_SNAPSHOT_VERSION
        );
        assert_eq!(snapshot.http(), http);
        assert_eq!(crate::scan_config::http_options(&shared), http);
        assert_eq!(snapshot.speed, 2);
        assert_eq!(snapshot.concurrency, 5);
        assert!(snapshot.live_audit_enabled);
        assert_eq!(
            snapshot.listeners,
            crate::net::listener_specs_of(&shared),
            "snapshot carries the extra listeners the project save persists"
        );
    }

    #[test]
    fn scan_concurrency_is_optional_in_the_project_file() {
        let default_json = serde_json::to_string(&ProjectScanner::default()).unwrap();
        assert!(!default_json.contains("concurrency"), "{default_json}");
        let old: ProjectScanner = serde_json::from_str(r#"{"speed":1,"accuracy":1}"#).unwrap();
        assert_eq!(old.concurrency, None);
        let chosen = ProjectScanner {
            concurrency: Some(3),
            ..Default::default()
        };
        let back: ProjectScanner =
            serde_json::from_str(&serde_json::to_string(&chosen).unwrap()).unwrap();
        assert_eq!(back.concurrency, Some(3));
        let settings = crate::net::ScanSettings::default();
        assert_eq!(settings.concurrency(), crate::net::DEFAULT_SCAN_CONCURRENCY);
        settings
            .concurrency
            .store(0, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(settings.concurrency(), 1, "never below one");
    }

    #[test]
    fn discover_content_round_trips_and_is_off_in_old_projects() {
        let default_json = serde_json::to_string(&ProjectScanner::default()).unwrap();
        assert!(!default_json.contains("discover"), "{default_json}");
        let old: ProjectScanner = serde_json::from_str(r#"{"speed":1,"accuracy":1}"#).unwrap();
        assert!(
            !crate::scan_config::ScanConfig::from_saved(&old)
                .crawl
                .discover_content
        );
        let mut c = crate::scan_config::ScanConfig::default();
        c.crawl.discover_content = true;
        let mut saved = ProjectScanner::default();
        c.save_into(&mut saved);
        let back: ProjectScanner =
            serde_json::from_str(&serde_json::to_string(&saved).unwrap()).unwrap();
        assert!(
            crate::scan_config::ScanConfig::from_saved(&back)
                .crawl
                .discover_content
        );
    }
}

/// The HTTP options in force on `shared`, both from their one owner,
/// `net::ConnState`, which the connections read without depending on this
/// module (AR-03).
pub fn http_options(shared: &crate::net::Shared) -> crate::burp_config::HttpOptions {
    crate::burp_config::HttpOptions {
        http2_enabled: shared.conn.http2.load(std::sync::atomic::Ordering::SeqCst),
        keep_alive: keep_alive(shared),
    }
}

/// Put `http` in force on `shared`.
pub fn apply_http_options(shared: &crate::net::Shared, http: &crate::burp_config::HttpOptions) {
    shared
        .conn
        .http2
        .store(http.http2_enabled, std::sync::atomic::Ordering::SeqCst);
    set_keep_alive(shared, http.keep_alive);
}

/// Put only the HTTP options that options files name in force (#1869).
pub fn apply_named_http_options(
    shared: &crate::net::Shared,
    named: &crate::burp_config::NamedHttpOptions,
) {
    let mut http = http_options(shared);
    named.set(&mut http);
    apply_http_options(shared, &http);
}

/// `http.http1.enable_keep_alive` in force on `shared`: whether a send
/// with no reuse choice of its own keeps its HTTP/1 connection open.
pub fn keep_alive(shared: &crate::net::Shared) -> bool {
    shared
        .conn
        .keep_alive
        .load(std::sync::atomic::Ordering::SeqCst)
}

/// Turn HTTP/1 keep-alive on or off, leaving the HTTP/2 switch alone.
pub fn set_keep_alive(shared: &crate::net::Shared, on: bool) {
    shared
        .conn
        .keep_alive
        .store(on, std::sync::atomic::Ordering::SeqCst);
}

/// #1007: the enabled checks of the user's BCheck library, kept apart from
/// the project's own [`ScanConfig::bchecks`] so a project file never takes
/// them in. The front end puts them in force at start and after every
/// library change; every audit reads both lists.
#[derive(Clone, Default)]
struct LibraryBchecks(std::sync::Arc<webprobe_support::sync::Mutex<Vec<String>>>);

/// Put the library's enabled BCheck sources in force.
pub fn set_library_bchecks(shared: &crate::net::Shared, sources: Vec<String>) {
    *shared.tool_state.get_or_insert::<LibraryBchecks>().0.lock() = sources;
}

/// The library's enabled BCheck sources in force now.
pub fn library_bchecks(shared: &crate::net::Shared) -> Vec<String> {
    shared
        .tool_state
        .get_or_insert::<LibraryBchecks>()
        .0
        .lock()
        .clone()
}
