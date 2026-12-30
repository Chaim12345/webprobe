//! Burp's resource pool settings beyond the request limit: a delay between
//! requests (fixed, or with random variation) and automatic back-off when
//! the target answers with chosen status codes. The key names and defaults
//! are those of a live Burp export
//! (`qa/burp-comparison-2026-12-07/mcp/project-options.json`,
//! `project_options.resource_pools.default_resource_pool`).
//!
//! Named pools are the entries of `custom_resource_pools`: a project keeps
//! them with the default pool's settings, and a scan task assigned to one by
//! name shares that pool's limit, delay and back-off with the other tasks
//! assigned to it.
//!
//! The request limit itself is `scan_cfg.concurrency` (already saved with
//! the project and set by `--scan-concurrency`); [`PoolOptions`] carries
//! whether it is on. The scan request pool in `scan_send` reads both.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// The short delay Burp's automatic throttling adds after an answer with
/// a throttling status. Burp documents it only as "a short delay between
/// requests", with no growth or cap, so it is fixed: a host that answers
/// every request with 429 slows the pool to about one request a second,
/// never less. A page that does so alone waits alone ([`PageLimits`]).
pub const THROTTLE_DELAY: Duration = Duration::from_secs(1);

/// The delay between requests learned each time a refused request is taken
/// once repeated: the target has a rate. It is at most [`THROTTLE_DELAY`].
const PACE_STEP: Duration = Duration::from_millis(10);
/// What the learned delay gives back after every [`PACE_EVERY`] requests with
/// no refusal; after [`PACE_FORGET`] of them it is dropped.
const PACE_BACK: Duration = Duration::from_millis(2);
const PACE_EVERY: u64 = 100;
const PACE_FORGET: u64 = 2000;

/// The name of the pool every task uses unless it is given another.
pub const DEFAULT_POOL_NAME: &str = "Default resource pool";

/// The longest delay between two requests, however far the increments go.
pub const MAX_DELAY_MILLIS: u64 = 3_600_000;

/// A pool's settings other than the request limit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PoolOptions {
    /// "Maximum concurrent requests" switched on (off: no limit).
    pub concurrent_request_limit_enabled: bool,
    /// "Delay between requests" switched on.
    pub throttle_interval_enabled: bool,
    pub throttle_interval_millis: u64,
    /// "With random variations".
    pub throttle_random_enabled: bool,
    /// "Increase delay in increments of": each request waits this much
    /// longer than the one before it. WebProbe's own keys.
    pub throttle_increment_enabled: bool,
    pub throttle_increment_millis: u64,
    /// "Automatic throttling" switched on.
    pub auto_backoff: bool,
    pub auto_backoff_after_429_status_returned: bool,
    pub auto_backoff_after_503_status_returned: bool,
    pub custom_auto_backoff_status_codes_enabled: bool,
    pub custom_auto_backoff_status_codes: Vec<u16>,
    /// `custom_resource_pools`: the project's named pools, as read, so an
    /// export gives back keys WebProbe does not use.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub custom_pools: Vec<Value>,
}

impl Default for PoolOptions {
    /// Burp's defaults, as exported.
    fn default() -> Self {
        PoolOptions {
            concurrent_request_limit_enabled: true,
            throttle_interval_enabled: false,
            throttle_interval_millis: 500,
            throttle_random_enabled: false,
            throttle_increment_enabled: false,
            throttle_increment_millis: 100,
            auto_backoff: true,
            auto_backoff_after_429_status_returned: true,
            auto_backoff_after_503_status_returned: false,
            custom_auto_backoff_status_codes_enabled: false,
            custom_auto_backoff_status_codes: Vec::new(),
            custom_pools: Vec::new(),
        }
    }
}

impl PoolOptions {
    /// True when a response with `status` starts a back-off.
    pub fn backs_off_on(&self, status: u16) -> bool {
        self.auto_backoff
            && ((status == 429 && self.auto_backoff_after_429_status_returned)
                || (status == 503 && self.auto_backoff_after_503_status_returned)
                || (self.custom_auto_backoff_status_codes_enabled
                    && self.custom_auto_backoff_status_codes.contains(&status)))
    }

    /// The pause before the next request may start, `rand01` in 0..1:
    /// the interval, or with random variation between half and one and a
    /// half times it. None when the delay is off.
    pub fn interval(&self, rand01: f64) -> Option<Duration> {
        self.interval_at(0, rand01)
    }

    /// The pause after the pool's request number `request` (from 1; 0 is
    /// the interval alone): the interval plus, with increments on,
    /// `request` increments.
    pub fn interval_at(&self, request: u64, rand01: f64) -> Option<Duration> {
        if !self.throttle_interval_enabled {
            return None;
        }
        let mut ms = self.throttle_interval_millis;
        if self.throttle_increment_enabled {
            let extra = self.throttle_increment_millis.saturating_mul(request);
            ms = ms.saturating_add(extra).min(MAX_DELAY_MILLIS);
        } else if self.throttle_random_enabled {
            ms = (ms as f64 * (0.5 + rand01.clamp(0.0, 1.0))).round() as u64;
        }
        (ms > 0).then(|| Duration::from_millis(ms))
    }

    /// Whether `other` delays requests the same way.
    fn same_delay(&self, other: &Self) -> bool {
        self.throttle_interval_enabled == other.throttle_interval_enabled
            && self.throttle_interval_millis == other.throttle_interval_millis
            && self.throttle_random_enabled == other.throttle_random_enabled
            && self.throttle_increment_enabled == other.throttle_increment_enabled
            && self.throttle_increment_millis == other.throttle_increment_millis
    }
}

/// When the pool may start its next request.
#[derive(Default, Debug)]
pub struct PoolClock {
    /// Earliest start of the next request (delay between requests).
    pub next_start: Option<Instant>,
    /// No request starts before this (automatic throttling).
    pub backoff_until: Option<Instant>,
    /// Requests started since the delay settings last changed: how many
    /// increments the next delay has.
    pub started: u64,
    /// The delay between requests learned from refusals that a repeat got
    /// past.
    pace: Duration,
    /// Requests started since the last refusal.
    clean: u64,
    /// The holds so far, and the one the delay was last learned from.
    holds: u64,
    learned: u64,
}

impl PoolClock {
    /// How long the next request must still wait at `now`; zero means it
    /// may start, and the clock is then advanced by `interval`.
    pub fn take_start(&mut self, now: Instant, interval: Option<Duration>) -> Duration {
        let ready = [self.next_start, self.backoff_until]
            .into_iter()
            .flatten()
            .max();
        if let Some(at) = ready.filter(|at| *at > now) {
            return at - now;
        }
        let gap = interval.unwrap_or_default() + self.pace;
        self.next_start = (!gap.is_zero()).then(|| now + gap);
        self.started = self.started.saturating_add(1);
        self.clean = self.clean.saturating_add(1);
        if self.clean >= PACE_FORGET {
            self.pace = Duration::ZERO;
        } else if self.clean.is_multiple_of(PACE_EVERY) && !self.pace.is_zero() {
            self.pace = self.pace.saturating_sub(PACE_BACK).max(PACE_STEP);
        }
        Duration::ZERO
    }

    /// Record an answer's status.
    pub fn observe(&mut self, now: Instant, status: u16, options: &PoolOptions) {
        if options.backs_off_on(status) {
            if self.backoff_until.is_none_or(|until| until <= now) {
                self.holds += 1;
            }
            self.clean = 0;
            self.backoff_until = Some(now + THROTTLE_DELAY);
        }
    }

    /// Start no request for `wait`: the target has enough to do.
    fn hold(&mut self, now: Instant, wait: Duration) {
        self.backoff_until = self.backoff_until.max(Some(now + wait));
    }

    /// A refused request was answered once repeated: waiting helps, so the
    /// requests are paced. Once for each hold.
    pub fn cured(&mut self) {
        if self.holds > self.learned {
            self.learned = self.holds;
            self.pace = (self.pace + PACE_STEP).min(THROTTLE_DELAY);
        }
    }
}

/// How many of the latest answers decide whether a page or its host sets a
/// limit, and how old they may be.
const LATEST_ANSWERS: usize = 256;
const LATEST_FOR: Duration = Duration::from_secs(30);

/// Throttled answers in a row after which a page counts as closed: its
/// answers say nothing about the probes any more.
const CLOSED_AFTER: u32 = 10;

/// Requests in a row that repeating did not help, after which a page's refused
/// requests are not repeated for a while.
const IN_VAIN_AT_MOST: u32 = 4;
const IN_VAIN_FOR: Duration = Duration::from_secs(60);

/// A longer `Retry-After` counts as this much: no scan waits for it anyway.
const LONGEST_RETRY_AFTER: Duration = Duration::from_secs(24 * 3600);

/// How long the pool must have room before another item is started.
const ROOM_FOR: Duration = Duration::from_millis(500);

/// A page of a host: what a request limit is often set for (a login, a
/// one-time code) while the rest of the site answers as usual.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Page {
    host: u64,
    path: u64,
}

impl Page {
    /// The page a raw request asks for: its path without the query string.
    pub fn of(host: &str, port: u16, raw: &[u8]) -> Self {
        use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
        let hash = BuildHasherDefault::<DefaultHasher>::default();
        let target = raw
            .split(|b| matches!(b, b' ' | b'\r' | b'\n'))
            .nth(1)
            .unwrap_or_default();
        let path = target.split(|b| *b == b'?').next().unwrap_or_default();
        Page {
            host: hash.hash_one((host.to_ascii_lowercase(), port)),
            path: hash.hash_one(path),
        }
    }
}

/// Which pages answer with a throttling status. Automatic throttling slows
/// a page alone while the others of its host still answer, and the whole
/// pool when they do not: one login page with a limit took 13 of the 30
/// minutes of a scan when it slowed every request.
#[derive(Default, Debug)]
pub struct PageLimits {
    latest: std::collections::VecDeque<(Instant, Page, bool)>,
    /// The limited pages: when the next request may go, and the throttled
    /// answers in a row.
    limited: HashMap<Page, (Instant, u32)>,
    in_vain: HashMap<Page, InVain>,
    /// The pages that asked to be left alone (`Retry-After`).
    told_to_wait: HashMap<Page, ToldToWait>,
}

#[derive(Debug)]
struct ToldToWait {
    /// When the page first said so, and until when it holds.
    since: Instant,
    until: Instant,
    /// The page answered a request sent in that time all the same.
    answers: bool,
}

/// The requests in a row for a page that were refused however often they were
/// repeated.
#[derive(Debug)]
struct InVain {
    /// When the last one was.
    at: Instant,
    times: u32,
    /// Other requests the page answered since the first.
    answered: u32,
}

impl PageLimits {
    /// Record that `page` asked for no request during `wait`.
    pub fn asked_to_wait(&mut self, now: Instant, page: Page, wait: Duration) {
        let told = self.told_to_wait.entry(page).or_insert(ToldToWait {
            since: now,
            until: now,
            answers: false,
        });
        if told.until < now {
            told.since = now;
        }
        told.until = told.until.max(now + wait.min(LONGEST_RETRY_AFTER));
    }

    /// Record that `page` answered a request sent at `sent`. One that was on
    /// its way when the page asked for quiet says nothing.
    pub fn answered(&mut self, sent: Instant, page: Page) {
        if let Some(told) = self.told_to_wait.get_mut(&page) {
            told.answers |= told.since < sent && sent < told.until;
        }
    }

    /// Whether `page` answers requests though it asked for none.
    pub fn answers_anyway(&self, page: Page) -> bool {
        self.told_to_wait
            .get(&page)
            .is_some_and(|told| told.answers)
    }

    fn still_to_wait(&self, now: Instant, page: Page) -> Option<Duration> {
        let until = self.told_to_wait.get(&page)?.until;
        until.checked_duration_since(now).filter(|d| !d.is_zero())
    }

    /// Whether `page` refuses requests for what they ask (an account that is
    /// locked) and not for how many there are: the same ones stay refused
    /// while others are answered. Waiting gains nothing then (#2207).
    fn refuses_by_content(&self, now: Instant, page: Page) -> bool {
        self.in_vain.get(&page).is_some_and(|v| {
            v.times >= IN_VAIN_AT_MOST
                && v.answered >= IN_VAIN_AT_MOST
                && now.duration_since(v.at) <= IN_VAIN_FOR
        }) && !self.closed(page)
    }

    /// Record an answer; true when it has to slow the whole pool.
    pub fn observe(&mut self, now: Instant, page: Page, throttled: bool) -> bool {
        while self.latest.len() >= LATEST_ANSWERS
            || (self.latest.front()).is_some_and(|(at, ..)| now.duration_since(*at) > LATEST_FOR)
        {
            self.latest.pop_front();
        }
        self.latest.push_back((now, page, throttled));
        if !throttled {
            self.limited.remove(&page);
            if let Some(refused) = self.in_vain.get_mut(&page) {
                refused.answered = refused.answered.saturating_add(1);
            }
            return false;
        }
        let slot = self.limited.entry(page).or_insert((now, 0));
        *slot = (now + THROTTLE_DELAY, slot.1.saturating_add(1));
        if self.refuses_by_content(now, page) {
            return false;
        }
        let (mut others, mut held) = (0usize, 0usize);
        for (_, p, throttled) in &self.latest {
            if p.host == page.host && p.path != page.path {
                others += 1;
                held += usize::from(*throttled);
            }
        }
        // Fewer than one in five of the other pages' answers: the page's
        // own limit.
        held * 5 >= others
    }

    /// How long a request for `page` must still wait; zero means it may
    /// go, and the next one for a limited page then waits its turn.
    pub fn take_turn(&mut self, now: Instant, page: Page) -> Duration {
        if self.refuses_by_content(now, page) {
            return Duration::ZERO;
        }
        let Some((next, _)) = self.limited.get_mut(&page) else {
            return Duration::ZERO;
        };
        if *next > now {
            return *next - now;
        }
        *next = now + THROTTLE_DELAY;
        Duration::ZERO
    }

    /// Record how repeating one refused request ended. A limit on attempts
    /// per user name refuses the same request for good, while one on
    /// requests per second takes it a little later.
    pub fn repeated(&mut self, now: Instant, page: Page, answered: bool) {
        if answered {
            self.in_vain.remove(&page);
        } else {
            let refused = self.in_vain.entry(page).or_insert(InVain {
                at: now,
                times: 0,
                answered: 0,
            });
            refused.at = now;
            refused.times = refused.times.saturating_add(1);
        }
    }

    /// Whether sending a refused request for `page` again may help.
    pub fn repeats_help(&self, now: Instant, page: Page) -> bool {
        !self.closed(page)
            && (self.in_vain.get(&page))
                .is_none_or(|v| v.times < IN_VAIN_AT_MOST || now.duration_since(v.at) > IN_VAIN_FOR)
    }

    pub fn closed(&self, page: Page) -> bool {
        (self.limited.get(&page)).is_some_and(|(_, in_a_row)| *in_a_row >= CLOSED_AFTER)
    }
}

/// The status code of a raw HTTP response.
pub fn status_of(resp: &[u8]) -> Option<u16> {
    let line = resp.split(|b| *b == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?;
    line.split_whitespace().nth(1)?.parse().ok()
}

const POOL_KEYS: [&str; 13] = [
    "auto_backoff",
    "auto_backoff_after_429_status_returned",
    "auto_backoff_after_503_status_returned",
    "concurrent_request_limit",
    "concurrent_request_limit_enabled",
    "custom_auto_backoff_status_codes",
    "custom_auto_backoff_status_codes_enabled",
    "name",
    "throttle_increment_enabled",
    "throttle_increment_millis",
    "throttle_interval_enabled",
    "throttle_interval_millis",
    "throttle_random_enabled",
];

/// One pool as an options tree writes it. The increment keys are written
/// only when on, so a default pool exports exactly as Burp's does.
fn pool_json(pool: &PoolOptions, limit: usize, name: &str) -> Value {
    let mut out = serde_json::json!({
        "auto_backoff": pool.auto_backoff,
        "auto_backoff_after_429_status_returned": pool.auto_backoff_after_429_status_returned,
        "auto_backoff_after_503_status_returned": pool.auto_backoff_after_503_status_returned,
        "concurrent_request_limit": limit,
        "concurrent_request_limit_enabled": pool.concurrent_request_limit_enabled,
        "custom_auto_backoff_status_codes": pool.custom_auto_backoff_status_codes,
        "custom_auto_backoff_status_codes_enabled": pool.custom_auto_backoff_status_codes_enabled,
        "name": name,
        "throttle_interval_enabled": pool.throttle_interval_enabled,
        "throttle_interval_millis": pool.throttle_interval_millis,
        "throttle_random_enabled": pool.throttle_random_enabled,
    });
    if pool.throttle_increment_enabled
        && let Some(map) = out.as_object_mut()
    {
        map.insert("throttle_increment_enabled".into(), true.into());
        map.insert(
            "throttle_increment_millis".into(),
            pool.throttle_increment_millis.into(),
        );
    }
    out
}

/// Add `project_options.resource_pools` to an exported options tree, as a
/// live Burp export lays it out.
pub fn add_resource_pool_options(options: &mut Value, pool: &PoolOptions, limit: usize) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let project = root
        .entry("project_options")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(project) = project.as_object_mut() else {
        return;
    };
    let default = pool_json(pool, limit, DEFAULT_POOL_NAME);
    project.insert(
        "resource_pools".to_string(),
        serde_json::json!({
            "custom_resource_pools": pool.custom_pools,
            "default_resource_pool": default,
        }),
    );
}

/// Read `resource_pools` (under `project_options`, or at the top level)
/// into `pool` and `limit`. Only keys present change; a value of the wrong
/// type or out of range is named in `notes` and left alone. True when the
/// tree has the section.
pub fn apply_resource_pool_options(
    json: &Value,
    pool: &mut PoolOptions,
    limit: &mut usize,
    notes: &mut Vec<String>,
) -> bool {
    let Some(section) = json
        .get("project_options")
        .and_then(|p| p.get("resource_pools"))
        .or_else(|| json.get("resource_pools"))
    else {
        return false;
    };
    let Some(section) = section.as_object() else {
        notes.push("resource_pools is not an object; ignored".to_string());
        return false;
    };
    match section.get("custom_resource_pools") {
        None => {}
        // The named pools, kept whole.
        Some(Value::Array(a)) => pool.custom_pools = a.clone(),
        Some(_) => notes.push("resource_pools.custom_resource_pools is not a list; ignored".into()),
    }
    let Some(d) = section.get("default_resource_pool") else {
        return true;
    };
    let Some(d) = d.as_object() else {
        notes.push("resource_pools.default_resource_pool is not an object; ignored".into());
        return true;
    };
    apply_pool_keys(d, pool, limit, notes);
    true
}

/// Read one pool's keys into `pool` and `limit`, naming what is wrong.
fn apply_pool_keys(
    d: &Map<String, Value>,
    pool: &mut PoolOptions,
    limit: &mut usize,
    notes: &mut Vec<String>,
) {
    for key in d.keys() {
        if !POOL_KEYS.contains(&key.as_str()) {
            notes.push(format!(
                "unsupported setting `resource_pools.default_resource_pool.{key}` ignored"
            ));
        }
    }
    let path = |k: &str| format!("resource_pools.default_resource_pool.{k}");
    if (d.get("name")).is_some_and(|name| name != DEFAULT_POOL_NAME) {
        notes.push(format!(
            "{} is not kept: it is {DEFAULT_POOL_NAME:?} here",
            path("name")
        ));
    }
    for (key, slot) in [
        ("auto_backoff", &mut pool.auto_backoff),
        (
            "auto_backoff_after_429_status_returned",
            &mut pool.auto_backoff_after_429_status_returned,
        ),
        (
            "auto_backoff_after_503_status_returned",
            &mut pool.auto_backoff_after_503_status_returned,
        ),
        (
            "concurrent_request_limit_enabled",
            &mut pool.concurrent_request_limit_enabled,
        ),
        (
            "custom_auto_backoff_status_codes_enabled",
            &mut pool.custom_auto_backoff_status_codes_enabled,
        ),
        (
            "throttle_interval_enabled",
            &mut pool.throttle_interval_enabled,
        ),
        ("throttle_random_enabled", &mut pool.throttle_random_enabled),
        (
            "throttle_increment_enabled",
            &mut pool.throttle_increment_enabled,
        ),
    ] {
        match d.get(key) {
            None => {}
            Some(Value::Bool(b)) => *slot = *b,
            Some(_) => notes.push(format!("{} is not true or false; ignored", path(key))),
        }
    }
    match d.get("throttle_interval_millis") {
        None => {}
        Some(v) => match v.as_u64() {
            Some(ms) => pool.throttle_interval_millis = ms,
            None => notes.push(format!(
                "{} is not a whole number; ignored",
                path("throttle_interval_millis")
            )),
        },
    }
    match d.get("throttle_increment_millis") {
        None => {}
        Some(v) => match v.as_u64() {
            Some(ms) => pool.throttle_increment_millis = ms,
            None => notes.push(format!(
                "{} is not a whole number; ignored",
                path("throttle_increment_millis")
            )),
        },
    }
    match d.get("concurrent_request_limit") {
        None => {}
        Some(v) => match v
            .as_u64()
            .filter(|n| (1..=crate::net::MAX_SCAN_CONCURRENCY as u64).contains(n))
        {
            Some(n) => *limit = n as usize,
            None => notes.push(format!(
                "{} must be 1 to {}; ignored",
                path("concurrent_request_limit"),
                crate::net::MAX_SCAN_CONCURRENCY
            )),
        },
    }
    match d.get("custom_auto_backoff_status_codes") {
        None => {}
        Some(Value::Array(a)) => {
            let codes: Option<Vec<u16>> = a
                .iter()
                .map(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
                        .filter(|n| (100..=999).contains(n))
                        .map(|n| n as u16)
                })
                .collect();
            match codes {
                Some(c) => pool.custom_auto_backoff_status_codes = c,
                None => notes.push(format!(
                    "{} holds a value that is not a status code; ignored",
                    path("custom_auto_backoff_status_codes")
                )),
            }
        }
        Some(_) => notes.push(format!(
            "{} is not a list; ignored",
            path("custom_auto_backoff_status_codes")
        )),
    }
}

/// The scan pool's settings and start clock (a tool-state slot of
/// `Shared`): read by the scan request pool in `scan_send`.
#[derive(Default)]
pub struct PoolState {
    options: std::sync::Mutex<PoolOptions>,
    clock: std::sync::Mutex<PoolClock>,
    pages: std::sync::Mutex<PageLimits>,
    /// Woken when a page with a limit gives an ordinary answer again.
    page_answered: std::sync::Condvar,
    /// Woken when the settings change, to cut a start wait short.
    changed: std::sync::Condvar,
    /// Requests that are out and have no answer yet.
    unanswered: std::sync::atomic::AtomicUsize,
}

crate::net::tool_slot!(
    /// [`PoolState`] as a tool-state slot of `Shared`.
    pub PoolStateSlot(PoolState)
);

/// A resource pool with a name: one of the project's, or the one a live
/// task saved with itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewPool {
    pub name: String,
    /// "Maximum concurrent requests", used when the options switch it on.
    pub limit: usize,
    pub options: PoolOptions,
}

/// The pool of one running scan task that does not use the default one.
#[derive(Clone)]
struct OwnPool {
    state: PoolStateSlot,
    permits: ScanPermitsSlot,
    limit: usize,
}

/// The pool a scan task uses instead of the default one.
#[derive(Clone)]
enum TaskPool {
    /// Its own, unlisted (a live task whose pool is no longer listed).
    Private(OwnPool),
    /// One of the project's named pools, looked up as it sends, so an edit
    /// applies at once and a deleted pool leaves the default one.
    Named(String),
}

crate::net::tool_slot!(
    /// The pool of each scan task that does not use the default one.
    TaskPools(webprobe_support::sync::Mutex<HashMap<u64, TaskPool>>)
);

crate::net::tool_slot!(
    /// The clock and permits of each named pool in use, by name.
    NamedPools(webprobe_support::sync::Mutex<HashMap<String, (PoolStateSlot, ScanPermitsSlot)>>)
);

/// Scan task `id` sends through a pool of its own.
pub fn set_task_pool(shared: &crate::net::Shared, id: u64, pool: &NewPool) {
    let own = OwnPool {
        state: PoolStateSlot::default(),
        permits: ScanPermitsSlot::default(),
        limit: pool.limit.clamp(1, crate::net::MAX_SCAN_CONCURRENCY),
    };
    own.state.set_options(pool.options.clone());
    let pools: TaskPools = shared.tool_state.get_or_insert();
    pools.lock().insert(id, TaskPool::Private(own));
}

/// Put scan task `id` in the named pool `name`; None (or the default
/// pool's name) puts it back in the default one.
pub fn assign_task(shared: &crate::net::Shared, id: u64, name: Option<&str>) {
    let pools: TaskPools = shared.tool_state.get_or_insert();
    let mut pools = pools.lock();
    match name.filter(|n| *n != DEFAULT_POOL_NAME) {
        Some(name) => pools.insert(id, TaskPool::Named(name.to_string())),
        None => pools.remove(&id),
    };
}

/// The named pool scan task `id` is assigned to, if it still exists.
pub fn assigned_pool(shared: &crate::net::Shared, id: u64) -> Option<String> {
    let slot: TaskPools = shared.tool_state.get_or_insert();
    let name = match slot.lock().get(&id) {
        Some(TaskPool::Named(name)) => name.clone(),
        _ => return None,
    };
    find_pool(shared, &name).map(|p| p.name)
}

/// Scan task `id` has ended: its pool goes.
pub fn drop_task_pool(shared: &crate::net::Shared, id: u64) {
    let pools: TaskPools = shared.tool_state.get_or_insert();
    pools.lock().remove(&id);
}

fn name_of(entry: &Value) -> Option<&str> {
    entry.get("name").and_then(Value::as_str)
}

/// A `custom_resource_pools` entry as a pool; absent keys are the
/// defaults. None for an entry without a name.
fn pool_of_entry(entry: &Value) -> Option<NewPool> {
    let map = entry.as_object()?;
    let name = name_of(entry)?.to_string();
    let mut options = PoolOptions::default();
    let mut limit = crate::net::DEFAULT_SCAN_CONCURRENCY;
    apply_pool_keys(map, &mut options, &mut limit, &mut Vec::new());
    Some(NewPool {
        name,
        limit,
        options,
    })
}

/// The project's named pools, in the order they were made.
pub fn named_pools(shared: &crate::net::Shared) -> Vec<NewPool> {
    let options = pool_state(shared).options();
    options
        .custom_pools
        .iter()
        .filter_map(pool_of_entry)
        .collect()
}

/// The named pool called `name`.
pub fn find_pool(shared: &crate::net::Shared, name: &str) -> Option<NewPool> {
    let options = pool_state(shared).options();
    let entry = options
        .custom_pools
        .iter()
        .find(|e| name_of(e) == Some(name))?;
    pool_of_entry(entry)
}

/// Add `pool` to the project's named pools, or replace the one of the same
/// name (keys WebProbe does not use are kept).
pub fn save_pool(shared: &crate::net::Shared, pool: &NewPool) {
    let state = pool_state(shared);
    let mut options = state.options();
    let limit = pool.limit.clamp(1, crate::net::MAX_SCAN_CONCURRENCY);
    let entry = pool_json(&pool.options, limit, &pool.name);
    match options
        .custom_pools
        .iter_mut()
        .find(|e| name_of(e) == Some(pool.name.as_str()))
    {
        Some(old) => {
            if let (Some(old), Value::Object(new)) = (old.as_object_mut(), entry) {
                old.remove("throttle_increment_enabled");
                old.remove("throttle_increment_millis");
                old.extend(new);
            }
        }
        None => options.custom_pools.push(entry),
    }
    state.set_options(options);
}

/// Add `pool` under its name, or the next free one ("Resource pool" for a
/// blank name; a number is added to a name in use). Returns the name.
pub fn create_pool(shared: &crate::net::Shared, mut pool: NewPool) -> String {
    let base = match pool.name.trim() {
        "" => "Resource pool",
        name => name,
    }
    .to_string();
    let taken = |name: &str| name == DEFAULT_POOL_NAME || find_pool(shared, name).is_some();
    let mut name = base.clone();
    let mut n = 1;
    while taken(&name) {
        n += 1;
        name = format!("{base} {n}");
    }
    pool.name = name.clone();
    save_pool(shared, &pool);
    name
}

/// Take the named pool `name` out of the project. Its tasks go back to the
/// default pool.
pub fn remove_pool(shared: &crate::net::Shared, name: &str) {
    let state = pool_state(shared);
    let mut options = state.options();
    options.custom_pools.retain(|e| name_of(e) != Some(name));
    state.set_options(options);
    let pools: TaskPools = shared.tool_state.get_or_insert();
    pools
        .lock()
        .retain(|_, p| !matches!(p, TaskPool::Named(n) if n == name));
}

/// The named pool `name` as a task sends through it.
fn named_runtime(shared: &crate::net::Shared, name: &str) -> Option<OwnPool> {
    let pool = find_pool(shared, name)?;
    let slot: NamedPools = shared.tool_state.get_or_insert();
    let (state, permits) = slot.lock().entry(pool.name).or_default().clone();
    if state.options() != pool.options {
        state.set_options(pool.options);
    }
    Some(OwnPool {
        state,
        permits,
        limit: pool.limit,
    })
}

/// One of the project's named pools, for a sender that is not a scan task.
pub struct NamedPool {
    pub state: PoolStateSlot,
    pub permits: ScanPermitsSlot,
    /// Requests at once; the most there can be when the pool sets no limit.
    pub limit: usize,
}

/// The named pool `name` as its scan tasks use it: the same places and the
/// same clock.
pub fn named_pool(shared: &crate::net::Shared, name: &str) -> Option<NamedPool> {
    let own = named_runtime(shared, name)?;
    let limited = own.state.options().concurrent_request_limit_enabled;
    Some(NamedPool {
        limit: if limited {
            own.limit
        } else {
            crate::net::MAX_SCAN_CONCURRENCY
        },
        state: own.state,
        permits: own.permits,
    })
}

/// The pool of the task this thread works for, when not the default one.
fn own_pool(shared: &crate::net::Shared) -> Option<OwnPool> {
    let id = shared.scan.run().id;
    let slot: TaskPools = shared.tool_state.get_or_insert();
    let pool = slot.lock().get(&id).cloned()?;
    match pool {
        TaskPool::Private(own) => Some(own),
        TaskPool::Named(name) => named_runtime(shared, &name),
    }
}

/// The request limit this thread's scan works under.
pub fn run_concurrency(shared: &crate::net::Shared) -> usize {
    own_pool(shared).map_or_else(|| shared.scan_cfg.concurrency(), |p| p.limit)
}

/// The pool settings and clock this thread's requests go by.
pub fn run_pool_state(shared: &crate::net::Shared) -> PoolStateSlot {
    own_pool(shared).map_or_else(|| pool_state(shared), |p| p.state)
}

/// The scan pool settings of `shared`.
pub fn pool_state(shared: &crate::net::Shared) -> PoolStateSlot {
    shared.tool_state.get_or_insert()
}

impl PoolState {
    pub fn options(&self) -> PoolOptions {
        self.options
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_options(&self, options: PoolOptions) {
        let restart = {
            let mut current = self.options.lock().unwrap_or_else(|e| e.into_inner());
            let restart = !current.same_delay(&options);
            *current = options;
            restart
        };
        if restart {
            // New delay settings count their increments from the start.
            self.clock.lock().unwrap_or_else(|e| e.into_inner()).started = 0;
        }
        self.changed.notify_all();
    }

    /// Record the status of an answer (automatic back-off).
    pub fn observe(&self, resp: &[u8]) {
        let Some(status) = status_of(resp) else {
            return;
        };
        let options = self.options();
        self.clock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .observe(Instant::now(), status, &options);
    }

    /// How many of the pool's requests wait for their answers.
    pub(crate) fn unanswered(&self) -> usize {
        self.unanswered.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Start no request of the pool for `wait`.
    pub(crate) fn hold(&self, wait: Duration) {
        let mut clock = self.clock.lock().unwrap_or_else(|e| e.into_inner());
        clock.hold(Instant::now(), wait);
    }

    fn pages(&self) -> std::sync::MutexGuard<'_, PageLimits> {
        self.pages.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// [`PoolState::observe`] for the answer to a request for `page`: a
    /// limit that is the page's own slows only that page. `sent` is when the
    /// request went out. True when the page has stopped answering anything
    /// else.
    pub fn observe_page(&self, sent: Instant, page: Page, resp: &[u8]) -> bool {
        let Some(status) = status_of(resp) else {
            return false;
        };
        let throttled = self.options().backs_off_on(status);
        let (whole_pool, closed) = {
            let now = Instant::now();
            let mut pages = self.pages();
            if let Some(wait) = throttled
                .then(|| crate::steady::retry_after(resp))
                .flatten()
            {
                pages.asked_to_wait(now, page, wait);
            }
            if !throttled {
                pages.answered(sent, page);
            }
            (pages.observe(now, page, throttled), pages.closed(page))
        };
        if !throttled {
            self.page_answered.notify_all();
        }
        if whole_pool {
            self.observe(resp);
        }
        closed
    }

    /// Wait until a request for `page` may go, or until `stopped` says so.
    /// Asked before a place in the pool is taken: a limited page must not
    /// keep the others from theirs.
    pub fn wait_for_page(&self, page: Page, stopped: impl Fn() -> bool) {
        let mut pages = self.pages();
        while !stopped() {
            let wait = pages.take_turn(Instant::now(), page);
            if wait.is_zero() {
                return;
            }
            pages = self
                .page_answered
                .wait_timeout(pages, wait.min(Duration::from_millis(100)))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Wait until the next request may start (the delay between requests
    /// and any back-off), or until `stopped` says so. The options are read
    /// afresh each round, so a delay set while this waits is kept (#1477).
    pub fn wait_for_start(&self, stopped: impl Fn() -> bool) {
        let mut clock = self.clock.lock().unwrap_or_else(|e| e.into_inner());
        while !stopped() {
            let interval = self
                .options()
                .interval_at(clock.started.saturating_add(1), rand::random::<f64>());
            let wait = clock.take_start(Instant::now(), interval);
            if wait.is_zero() {
                return;
            }
            clock = self
                .changed
                .wait_timeout(clock, wait.min(Duration::from_millis(100)))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

/// Add the scan pool of `shared` to an exported options tree.
pub fn export_from(shared: &crate::net::Shared, options: &mut Value) {
    let pool = pool_state(shared).options();
    add_resource_pool_options(options, &pool, shared.scan_cfg.concurrency());
}

/// Apply a tree's `resource_pools` to the scan pool of `shared` (the
/// request limit included). True when the tree has the section.
pub fn apply_to(shared: &crate::net::Shared, json: &Value, notes: &mut Vec<String>) -> bool {
    let permits = pool_state(shared);
    let mut pool = permits.options();
    let mut limit = shared.scan_cfg.concurrency();
    if !apply_resource_pool_options(json, &mut pool, &mut limit, notes) {
        return false;
    }
    permits.set_options(pool);
    shared
        .scan_cfg
        .concurrency
        .store(limit, std::sync::atomic::Ordering::SeqCst);
    true
}

/// One request to a scan or crawl target through the resource pool: it
/// waits for a place under the limit and for any delay or back-off, and
/// its answer's status feeds the back-off. Every Scanner and crawler send
/// that is not an audit check's (crawl fetches, crawl logins, fetched
/// scripts, a marked audit's base request, BCheck test sends) goes
/// through here, so a crawl shares the pool with the audits. It does not
/// wait for paused task execution: these callers pause where they did
/// before (a BCheck test from the Extensions tab never waits on it).
pub fn pooled_exchange(
    shared: &crate::net::Shared,
    https: bool,
    host: &str,
    port: u16,
    raw: &[u8],
) -> crate::net::Upstream {
    pooled_with(
        shared,
        &crate::net::SendContext::capture(),
        https,
        host,
        port,
        raw,
    )
}

/// How long a request that puts a target back as it was may wait: for its
/// place in the pool, to connect, and for each piece of its answer.
pub(crate) const RESTORE_WAIT: Duration = Duration::from_secs(10);

/// A place in the pool of this thread's task for one request with `ctx`,
/// once it may start. None when the scan was stopped: a stop lets a request
/// past a full pool so that it never hangs, and it must not be sent then, or
/// a cancel would put requests on the wire over the pool's limit.
pub(crate) fn place(
    shared: &crate::net::Shared,
    ctx: &crate::net::SendContext,
) -> Option<ScanPermit> {
    let give_up = ctx.restores.then(|| Instant::now() + RESTORE_WAIT);
    let permit = scan_permits(shared).acquire_until(shared, give_up);
    let run = shared.scan.run();
    let stopped = run.stop.load(std::sync::atomic::Ordering::SeqCst);
    (ctx.restores || !stopped).then_some(permit)
}

pub(crate) fn pooled_with(
    shared: &crate::net::Shared,
    ctx: &crate::net::SendContext,
    https: bool,
    host: &str,
    port: u16,
    raw: &[u8],
) -> crate::net::Upstream {
    wait_for_page(shared, ctx, host, port, raw);
    pooled_timed(shared, ctx, https, host, port, raw).0
}

/// Wait until the page `raw` asks for may get its next request. Not part of
/// [`pooled_timed`]: a caller that holds the host's timing gate waits here
/// before it takes the gate, or every other request to the host waits too.
pub(crate) fn wait_for_page(
    shared: &crate::net::Shared,
    ctx: &crate::net::SendContext,
    host: &str,
    port: u16,
    raw: &[u8],
) {
    if ctx.restores {
        return;
    }
    let asked = Instant::now();
    let run = shared.scan.run();
    run_pool_state(shared).wait_for_page(Page::of(host, port, raw), || {
        run.stop.load(std::sync::atomic::Ordering::SeqCst)
    });
    crate::net::check_stats::waits(shared).add_pool(asked.elapsed());
}

/// Whether `raw`, which its page has just refused with 429, may be answered
/// when it is sent again on the page's next turn.
pub(crate) fn repeats_help(shared: &crate::net::Shared, host: &str, port: u16, raw: &[u8]) -> bool {
    let pool = run_pool_state(shared);
    pool.options().backs_off_on(429)
        && pool
            .pages()
            .repeats_help(Instant::now(), Page::of(host, port, raw))
}

/// Whether the page `raw` asks for answers requests though its `Retry-After`
/// asked for none.
pub(crate) fn answers_anyway(
    shared: &crate::net::Shared,
    host: &str,
    port: u16,
    raw: &[u8],
) -> bool {
    run_pool_state(shared)
        .pages()
        .answers_anyway(Page::of(host, port, raw))
}

/// How much longer the page `raw` asks for wants no request, as its last
/// `Retry-After` said.
pub(crate) fn asks_to_wait(
    shared: &crate::net::Shared,
    host: &str,
    port: u16,
    raw: &[u8],
) -> Option<Duration> {
    run_pool_state(shared)
        .pages()
        .still_to_wait(Instant::now(), Page::of(host, port, raw))
}

/// Record whether `raw`, refused with 429 and repeated, was answered at last.
pub(crate) fn repeated(
    shared: &crate::net::Shared,
    host: &str,
    port: u16,
    raw: &[u8],
    answered: bool,
) {
    let page = Page::of(host, port, raw);
    if answered {
        run_pool_state(shared)
            .clock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cured();
    }
    run_pool_state(shared)
        .pages()
        .repeated(Instant::now(), page, answered);
}

/// Why a scan's request must not be sent: its URL is excluded (#2406). The
/// crawl and the choice of what is audited go by the same exclusions; this is
/// for what a check asks of the host besides the page it audits.
fn excluded(
    shared: &crate::net::Shared,
    ctx: &crate::net::SendContext,
    (https, host, port): (bool, &str, u16),
    raw: &[u8],
) -> Option<String> {
    let run = shared.scan.run();
    let prefixes = run.excluded.lock().clone();
    if !crate::exclusions::any(shared, &prefixes) {
        return None;
    }
    let url_of = |raw: &[u8]| crate::net::request_url(host, port, https, raw);
    let url = url_of(raw);
    let own = ctx
        .audited
        .as_ref()
        .map(|audited| url_of(audited.request()));
    if !crate::exclusions::excludes(shared, &prefixes, &url, own.as_deref()) {
        return None;
    }
    if run
        .left_out
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        == 0
    {
        shared.event(
            webprobe_support::diagnostics::Level::Info,
            "scan.scope.left_out",
            "The scan does not send requests whose URL is excluded",
            &[],
        );
    }
    Some(format!("not sent: {url} is excluded"))
}

/// [`pooled_with`] without the wait for the page, and how long the exchange took once it had its place: the
/// wait for one, or for the pool's delay, says nothing of the target.
pub(crate) fn pooled_timed(
    shared: &crate::net::Shared,
    ctx: &crate::net::SendContext,
    https: bool,
    host: &str,
    port: u16,
    raw: &[u8],
) -> (crate::net::Upstream, Duration) {
    if let Some(why) = excluded(shared, ctx, (https, host, port), raw) {
        let up = crate::net::Upstream {
            error: Some(why),
            ..Default::default()
        };
        return (up, Duration::ZERO);
    }
    let ctx = &crate::net::scan_reuse::for_scan(shared, ctx, raw);
    let asked = Instant::now();
    let place = place(shared, ctx);
    let started = Instant::now();
    crate::net::check_stats::waits(shared).add_pool(started - asked);
    let Some(_place) = place else {
        return Default::default();
    };
    let pool = run_pool_state(shared);
    pool.unanswered
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let up = crate::net::send_to(
        shared,
        ctx,
        crate::net::SendTarget::new(host, port, https),
        raw,
        None,
    );
    pool.unanswered
        .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    let took = started.elapsed();
    // A page that answers every request with "too many" tells a check
    // nothing: such a request counts as failed for `scanner.error_handling`,
    // which leaves out the rest of the item.
    if let Some(resp) = &up.resp
        && pool.observe_page(started, Page::of(host, port, raw), resp)
        && ctx.tool == Some("Scanner")
    {
        crate::net::fail_last_scanner_send();
    }
    (up, took)
}

/// Burp's resource pool for the Scanner: at most
/// `scan_cfg.concurrency()` scan requests are in flight at once, across
/// every scan and crawl task (one pool, as Burp's default resource pool is
/// shared by the tasks that use it). The limit is read on every wait, so a
/// change applies to requests not yet started. Places go out in the order
/// they were asked for, so a task that asks again the moment its request
/// ends cannot keep the others out.
#[derive(Default)]
pub struct ScanPermits {
    places: std::sync::Mutex<Places>,
    freed: std::sync::Condvar,
    /// Who waits for room looks now and then; nothing wakes it.
    look: std::sync::Condvar,
}

#[derive(Default)]
struct Places {
    in_flight: usize,
    /// The requests waiting for a place, the longest waiting first.
    waiting: std::collections::VecDeque<u64>,
    next_turn: u64,
}

crate::net::tool_slot!(
    /// [`ScanPermits`] as a tool-state slot of `Shared`.
    pub ScanPermitsSlot(ScanPermits)
);

/// The scan request pool this thread's requests wait in: its task's own,
/// else the default pool of `shared`.
pub fn scan_permits(shared: &crate::net::Shared) -> ScanPermitsSlot {
    own_pool(shared).map_or_else(|| shared.tool_state.get_or_insert(), |p| p.permits)
}

/// One request's place in the pool, given back on drop.
pub struct ScanPermit {
    pool: ScanPermitsSlot,
}

impl ScanPermits {
    /// Requests in flight now.
    pub fn in_flight(&self) -> usize {
        self.places().in_flight
    }

    /// Requests waiting for a place now.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.places().waiting.len()
    }

    fn places(&self) -> std::sync::MutexGuard<'_, Places> {
        self.places.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl ScanPermitsSlot {
    /// Wait for a place under the current limit. A stopped scan does not
    /// wait (its send is about to be refused or cut short anyway), so a
    /// stop never hangs behind a full pool.
    pub fn acquire(&self, shared: &crate::net::Shared) -> ScanPermit {
        self.acquire_until(shared, None)
    }

    /// [`ScanPermitsSlot::acquire`]; with `give_up`, for a request that is
    /// sent after a stop too, a stop does not end the wait and that time
    /// does. The request then goes over the limit: leaving a target changed
    /// is worse than one request too many.
    fn acquire_until(&self, shared: &crate::net::Shared, give_up: Option<Instant>) -> ScanPermit {
        let stopped = || {
            shared
                .scan
                .run()
                .stop
                .load(std::sync::atomic::Ordering::SeqCst)
        };
        // A place in the pool comes first and the delay between requests
        // and any back-off last (#1477): the clock is asked when the request
        // can really start, so one that queued behind a full pool cannot
        // start on a turn it was given before a back-off or a new delay.
        let state = run_pool_state(shared);
        let ends = || give_up.map_or_else(stopped, |at| Instant::now() >= at);
        let limit = || {
            if state.options().concurrent_request_limit_enabled {
                run_concurrency(shared)
            } else {
                crate::net::MAX_SCAN_CONCURRENCY
            }
        };
        // The place is held by the permit from here, so a stop or a panic
        // while waiting for the clock gives it back.
        let permit = self
            .acquire_within(limit, ends)
            .unwrap_or_else(|| self.enter());
        state.wait_for_start(stopped);
        permit
    }

    /// Wait until at most half of the places of `shared`'s pool have been
    /// taken for [`ROOM_FOR`]: what runs now cannot fill it. False when
    /// `gave_up` says so first.
    pub fn wait_for_room(&self, shared: &crate::net::Shared, gave_up: impl Fn() -> bool) -> bool {
        let mut since = Instant::now();
        let mut places = self.places();
        loop {
            // A paused task leaves the pool empty as well.
            let busy = places.in_flight * 2 > run_concurrency(shared)
                || !places.waiting.is_empty()
                || shared.scan.held();
            if busy {
                since = Instant::now();
            }
            if gave_up() {
                return false;
            }
            if since.elapsed() >= ROOM_FOR {
                return true;
            }
            places = self
                .look
                .wait_timeout(places, Duration::from_millis(50))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Wait for a place under `limit` (asked again on every look), behind
    /// those who asked before, until `gave_up` says so; None then.
    pub(crate) fn acquire_within(
        &self,
        limit: impl Fn() -> usize,
        gave_up: impl Fn() -> bool,
    ) -> Option<ScanPermit> {
        let mut places = self.places();
        let turn = places.next_turn;
        places.next_turn += 1;
        places.waiting.push_back(turn);
        let got = loop {
            if places.waiting.front() == Some(&turn) && places.in_flight < limit() {
                places.in_flight += 1;
                break true;
            }
            if gave_up() {
                break false;
            }
            places = self
                .freed
                .wait_timeout(places, std::time::Duration::from_millis(100))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        };
        places.waiting.retain(|t| *t != turn);
        // The one behind may have a place too.
        if !places.waiting.is_empty() {
            self.freed.notify_all();
        }
        drop(places);
        got.then(|| ScanPermit { pool: self.clone() })
    }

    /// A place whatever the limit.
    fn enter(&self) -> ScanPermit {
        self.places().in_flight += 1;
        ScanPermit { pool: self.clone() }
    }
}

impl Drop for ScanPermit {
    fn drop(&mut self) {
        let mut places = self.pool.places();
        places.in_flight = places.in_flight.saturating_sub(1);
        drop(places);
        self.pool.freed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn burp_export() -> Value {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-comparison-2026-12-07/mcp/project-options.json"
        ))
        .unwrap();
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn defaults_are_burps_and_export_as_burp_does() {
        let burp = burp_export();
        let want = &burp["project_options"]["resource_pools"];
        let mut out = serde_json::json!({});
        add_resource_pool_options(&mut out, &PoolOptions::default(), 10);
        assert_eq!(&out["project_options"]["resource_pools"], want);
        let (mut pool, mut limit, mut notes) = (PoolOptions::default(), 3, Vec::new());
        assert!(apply_resource_pool_options(
            &burp, &mut pool, &mut limit, &mut notes
        ));
        assert_eq!((pool, limit), (PoolOptions::default(), 10));
        assert!(notes.is_empty(), "{notes:?}");
    }

    #[test]
    fn every_key_round_trips_and_bad_values_are_named() {
        let want = PoolOptions {
            concurrent_request_limit_enabled: false,
            throttle_interval_enabled: true,
            throttle_interval_millis: 250,
            throttle_random_enabled: true,
            throttle_increment_enabled: true,
            throttle_increment_millis: 40,
            auto_backoff: true,
            auto_backoff_after_429_status_returned: false,
            auto_backoff_after_503_status_returned: true,
            custom_auto_backoff_status_codes_enabled: true,
            custom_auto_backoff_status_codes: vec![418, 502],
            custom_pools: vec![serde_json::json!({"name": "slow"})],
        };
        let mut out = serde_json::json!({});
        add_resource_pool_options(&mut out, &want, 4);
        let (mut got, mut limit, mut notes) = (PoolOptions::default(), 10, Vec::new());
        assert!(apply_resource_pool_options(
            &out, &mut got, &mut limit, &mut notes
        ));
        assert_eq!((&got, limit), (&want, 4));
        assert!(notes.is_empty(), "{notes:?}");
        let bad = serde_json::json!({"resource_pools": {"default_resource_pool": {
            "concurrent_request_limit": 0, "throttle_interval_millis": "x",
            "auto_backoff": 1, "custom_auto_backoff_status_codes": ["abc"], "colour": 1}}});
        let mut notes = Vec::new();
        let before = got.clone();
        assert!(apply_resource_pool_options(
            &bad, &mut got, &mut limit, &mut notes
        ));
        assert_eq!((&got, limit), (&before, 4), "nothing changed");
        assert_eq!(notes.len(), 5, "{notes:?}");
    }

    #[test]
    fn throttling_adds_a_short_fixed_delay_that_never_grows() {
        let opts = PoolOptions::default();
        let t = Instant::now();
        let mut c = PoolClock::default();
        c.observe(t, 429, &opts);
        assert_eq!(c.take_start(t, None), THROTTLE_DELAY);
        // Ten more in a row: still one short delay from the last, not a
        // growing back-off (a rate-limited page must not stall a scan).
        for _ in 0..10 {
            c.observe(t, 429, &opts);
        }
        assert_eq!(c.take_start(t, None), THROTTLE_DELAY);
        let later = t + THROTTLE_DELAY;
        assert_eq!(c.take_start(later, None), Duration::ZERO);
        c.observe(later, 200, &opts);
        assert_eq!(c.take_start(later, None), Duration::ZERO);
        // 503 backs off only when switched on; auto_backoff off stops all.
        let mut c = PoolClock::default();
        c.observe(t, 503, &opts);
        assert_eq!(c.take_start(t, None), Duration::ZERO);
        let off = PoolOptions {
            auto_backoff: false,
            ..PoolOptions::default()
        };
        c.observe(t, 429, &off);
        assert_eq!(c.take_start(t, None), Duration::ZERO);
    }

    /// A refused request that a repeat gets past means the target has a rate;
    /// one that stays refused (a filter) does not.
    #[test]
    fn a_rate_that_a_repeat_gets_past_is_paced() {
        let opts = PoolOptions::default();
        let mut t = Instant::now();
        let mut c = PoolClock::default();
        for pace in [10, 20] {
            c.observe(t, 429, &opts);
            t += THROTTLE_DELAY;
            c.cured();
            c.cured();
            assert_eq!(c.take_start(t, None), Duration::ZERO);
            assert_eq!(c.take_start(t, None), Duration::from_millis(pace));
            t += Duration::from_millis(pace);
        }
        // Two milliseconds back after a hundred requests without a refusal.
        for _ in 0..100 {
            t += Duration::from_millis(20);
            assert_eq!(c.take_start(t, None), Duration::ZERO);
        }
        t += Duration::from_millis(20);
        assert_eq!(c.take_start(t, None), Duration::ZERO);
        assert_eq!(c.take_start(t, None), Duration::from_millis(18));
        // A configured delay comes on top.
        t += Duration::from_millis(18);
        assert_eq!(c.take_start(t, Some(THROTTLE_DELAY)), Duration::ZERO);
        assert_eq!(c.take_start(t, None), Duration::from_millis(1018));
    }

    /// A login page with a limit of its own waits alone; a host that
    /// throttles every page slows the pool.
    #[test]
    fn a_page_limit_does_not_slow_the_other_pages() {
        let page = |path: &str| Page::of("lab", 80, format!("GET {path} HTTP/1.1\r\n").as_bytes());
        let (login, shop) = (page("/login"), page("/shop"));
        assert_eq!(login, page("/login?user=x"));
        assert_ne!(login, Page::of("other", 80, b"GET /login HTTP/1.1\r\n"));
        let t = Instant::now();
        let mut limits = PageLimits::default();
        // Nothing is known of the other pages yet.
        assert!(limits.observe(t, login, true));
        limits.observe(t, shop, false);
        assert!(!limits.observe(t, login, true));
        assert_eq!(limits.take_turn(t, shop), Duration::ZERO);
        assert_eq!(limits.take_turn(t, login), THROTTLE_DELAY);
        // One request a second, however many wait.
        let later = t + THROTTLE_DELAY;
        assert_eq!(limits.take_turn(later, login), Duration::ZERO);
        assert_eq!(limits.take_turn(later, login), THROTTLE_DELAY);
        // An ordinary answer ends it.
        limits.observe(later, login, false);
        assert_eq!(limits.take_turn(later, login), Duration::ZERO);

        // The host begins to refuse whatever is asked.
        let refused = (0..200)
            .filter(|n| limits.observe(later, page(&format!("/p{n}")), true))
            .count();
        assert!(refused > 150, "{refused}");
    }

    #[test]
    fn a_page_that_only_says_too_many_is_closed_until_it_answers() {
        let page = Page::of("lab", 80, b"POST /otp HTTP/1.1\r\n");
        let mut limits = PageLimits::default();
        let t = Instant::now();
        for n in 1..=CLOSED_AFTER {
            limits.observe(t, page, true);
            assert_eq!(limits.closed(page), n == CLOSED_AFTER);
        }
        limits.observe(t, page, false);
        assert!(!limits.closed(page));
    }

    /// A limit on attempts per user name: other requests are answered, the
    /// refused ones never are.
    #[test]
    fn a_page_where_repeating_never_helps_gets_no_more_repeats() {
        let page = Page::of("lab", 80, b"POST /login HTTP/1.1\r\n");
        let other = Page::of("lab", 80, b"POST /otp HTTP/1.1\r\n");
        let mut limits = PageLimits::default();
        let t = Instant::now();
        for _ in 0..IN_VAIN_AT_MOST {
            assert!(limits.repeats_help(t, page));
            limits.repeated(t, page, false);
        }
        assert!(!limits.repeats_help(t, page));
        assert!(limits.repeats_help(t, other));
        // One request tries again a little later, and one that is answered
        // gives the page its repeats back.
        let later = t + IN_VAIN_FOR + Duration::from_millis(1);
        assert!(limits.repeats_help(later, page));
        limits.repeated(later, page, false);
        assert!(!limits.repeats_help(later, page));
        limits.repeated(later, page, true);
        assert!(limits.repeats_help(later, page));
    }

    /// #2207: a locked account is refused at any pace, and the page answers
    /// for the others meanwhile.
    #[test]
    fn a_page_that_refuses_by_content_is_not_slowed() {
        let page = Page::of("lab", 80, b"POST /otp HTTP/1.1\r\n");
        let t = Instant::now();
        let refused_in_vain = |answers: u32| {
            let mut limits = PageLimits::default();
            for n in 0..IN_VAIN_AT_MOST {
                limits.repeated(t, page, false);
                if n < answers {
                    limits.observe(t, page, false);
                }
            }
            limits
        };
        // A limit on requests per second: nothing gets through meanwhile.
        let mut limits = refused_in_vain(1);
        limits.observe(t, page, true);
        assert_eq!(limits.take_turn(t, page), THROTTLE_DELAY);

        let mut limits = refused_in_vain(IN_VAIN_AT_MOST);
        for n in 1..=CLOSED_AFTER {
            let slow = limits.observe(t, page, true);
            assert_eq!(slow, n == CLOSED_AFTER, "{n}");
            // Refusals only, in the end: back to the slow pace.
            let wait = limits.take_turn(t, page);
            assert_eq!(wait.is_zero(), n < CLOSED_AFTER, "{n}");
        }
        limits.observe(t, page, false);
        limits.observe(t, page, true);
        assert!(limits.take_turn(t, page).is_zero());
        // Looked at anew after a while.
        let later = t + IN_VAIN_FOR + Duration::from_millis(1);
        limits.observe(later, page, true);
        assert_eq!(limits.take_turn(later, page), THROTTLE_DELAY);
        assert!(limits.repeats_help(later, page));
        // A repeated request that is answered: a limit on the pace after all.
        limits.repeated(t, page, true);
        limits.observe(t, page, true);
        assert_eq!(limits.take_turn(t, page), THROTTLE_DELAY);
    }

    #[test]
    fn a_page_that_answers_during_its_retry_after_is_noticed() {
        let page = Page::of("lab", 80, b"POST /otp HTTP/1.1\r\n");
        let t = Instant::now();
        let mut limits = PageLimits::default();
        let after = |seconds| t + Duration::from_secs(seconds);
        limits.asked_to_wait(after(1), page, Duration::from_secs(60));
        assert!(!limits.answers_anyway(page));
        limits.answered(t, page);
        assert!(!limits.answers_anyway(page), "it was on its way already");
        limits.answered(after(62), page);
        assert!(!limits.answers_anyway(page), "it waited as asked");
        limits.asked_to_wait(after(70), page, Duration::from_secs(60));
        limits.answered(after(65), page);
        assert!(!limits.answers_anyway(page), "sent before the second time");
        limits.answered(after(71), page);
        assert!(limits.answers_anyway(page));
    }

    #[test]
    fn the_delay_spaces_starts_and_random_variation_stays_in_range() {
        let opts = PoolOptions {
            throttle_interval_enabled: true,
            throttle_interval_millis: 200,
            ..PoolOptions::default()
        };
        let t = Instant::now();
        let mut c = PoolClock::default();
        assert_eq!(c.take_start(t, opts.interval(0.5)), Duration::ZERO);
        assert_eq!(
            c.take_start(t + Duration::from_millis(50), opts.interval(0.5)),
            Duration::from_millis(150)
        );
        let random = PoolOptions {
            throttle_random_enabled: true,
            ..opts.clone()
        };
        assert_eq!(random.interval(0.0), Some(Duration::from_millis(100)));
        assert_eq!(random.interval(1.0), Some(Duration::from_millis(300)));
        assert_eq!(PoolOptions::default().interval(0.5), None);
        assert_eq!(status_of(b"HTTP/1.1 429 Too Many\r\n\r\n"), Some(429));
        assert_eq!(status_of(b"HTTP/2 503\r\n"), Some(503));
    }

    #[test]
    fn each_increment_lengthens_the_delay_on_the_request_clock() {
        let opts = PoolOptions {
            throttle_interval_enabled: true,
            throttle_interval_millis: 100,
            throttle_increment_enabled: true,
            throttle_increment_millis: 50,
            ..PoolOptions::default()
        };
        let mut at = Instant::now();
        let mut c = PoolClock::default();
        let mut waits = Vec::new();
        for _ in 0..3 {
            let interval = opts.interval_at(c.started + 1, 0.0);
            assert_eq!(c.take_start(at, interval), Duration::ZERO);
            let wait = c.take_start(at, None);
            waits.push(wait.as_millis());
            at += wait;
        }
        assert_eq!(waits, [150, 200, 250]);
        let far = opts.interval_at(u64::MAX, 0.0);
        assert_eq!(far, Some(Duration::from_millis(MAX_DELAY_MILLIS)));
    }

    #[test]
    fn new_delay_settings_count_increments_from_the_start() {
        let state = PoolState::default();
        state
            .clock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .started = 7;
        state.set_options(PoolOptions::default());
        assert_eq!(
            state
                .clock
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .started,
            7
        );
        state.set_options(PoolOptions {
            throttle_interval_enabled: true,
            ..PoolOptions::default()
        });
        assert_eq!(
            state
                .clock
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .started,
            0
        );
    }

    fn pool(name: &str, limit: usize) -> NewPool {
        NewPool {
            name: name.to_string(),
            limit,
            options: PoolOptions::default(),
        }
    }

    #[test]
    fn named_pools_are_listed_edited_and_exported_with_the_project_options() {
        let shared = crate::net::Shared::in_memory();
        assert_eq!(create_pool(&shared, pool("Slow", 2)), "Slow");
        assert_eq!(create_pool(&shared, pool("Slow", 3)), "Slow 2");
        assert_eq!(create_pool(&shared, pool("  ", 4)), "Resource pool");
        let mut slow = find_pool(&shared, "Slow").unwrap();
        slow.options.throttle_interval_enabled = true;
        slow.options.throttle_increment_enabled = true;
        save_pool(&shared, &slow);
        assert_eq!(find_pool(&shared, "Slow"), Some(slow.clone()));
        let mut tree = serde_json::json!({});
        export_from(&shared, &mut tree);
        let fresh = crate::net::Shared::in_memory();
        let mut notes = Vec::new();
        assert!(apply_to(&fresh, &tree, &mut notes));
        assert_eq!(named_pools(&fresh), named_pools(&shared));
        assert!(notes.is_empty(), "{notes:?}");
        remove_pool(&shared, "Slow");
        let names: Vec<String> = named_pools(&shared).into_iter().map(|p| p.name).collect();
        assert_eq!(names, ["Slow 2", "Resource pool"]);
    }

    #[test]
    fn tasks_in_one_named_pool_share_its_limit_and_clock() {
        let shared = crate::net::Shared::in_memory();
        create_pool(&shared, pool("Slow", 2));
        assign_task(&shared, 0, Some("Slow"));
        assert_eq!(run_concurrency(&shared), 2);
        let first = (run_pool_state(&shared), scan_permits(&shared));
        let held = first.1.acquire(&shared);
        // Another look-up (as another task of the pool makes) sees the
        // same permits and clock.
        assert_eq!(scan_permits(&shared).in_flight(), 1);
        assert!(std::ptr::eq(&*run_pool_state(&shared), &*first.0));
        drop(held);
        assert_eq!(scan_permits(&shared).in_flight(), 0);
        let mut edited = pool("Slow", 5);
        edited.options.throttle_interval_enabled = true;
        save_pool(&shared, &edited);
        assert_eq!(run_concurrency(&shared), 5, "an edit applies at once");
        assert!(run_pool_state(&shared).options().throttle_interval_enabled);
        remove_pool(&shared, "Slow");
        assert_eq!(assigned_pool(&shared, 0), None);
        assert_eq!(run_concurrency(&shared), shared.scan_cfg.concurrency());
    }
}
