//! Burp's resource pool settings beyond the request limit: a delay between
//! requests (fixed, or with random variation) and automatic back-off when
//! the target answers with chosen status codes. The key names and defaults
//! are those of a live Burp export
//! (`qa/burp-comparison-2026-12-07/mcp/project-options.json`,
//! `project_options.resource_pools.default_resource_pool`).
//!
//! The request limit itself is `scan_cfg.concurrency` (already saved with
//! the project and set by `--scan-concurrency`); [`PoolOptions`] carries
//! whether it is on. The scan request pool in `scan_send` reads both.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::time::{Duration, Instant};

/// The short delay Burp's automatic throttling adds after an answer with
/// a throttling status. Burp documents it only as "a short delay between
/// requests", with no growth or cap, so it is fixed: a page that answers
/// every request with 429 slows the pool to about one request a second,
/// never less.
pub const THROTTLE_DELAY: Duration = Duration::from_secs(1);

/// The default resource pool's settings other than the request limit.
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
    /// "Automatic throttling" switched on.
    pub auto_backoff: bool,
    pub auto_backoff_after_429_status_returned: bool,
    pub auto_backoff_after_503_status_returned: bool,
    pub custom_auto_backoff_status_codes_enabled: bool,
    pub custom_auto_backoff_status_codes: Vec<u16>,
    /// `custom_resource_pools` as read, kept so an export gives back what
    /// was imported. Scan tasks use the default pool.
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
        if !self.throttle_interval_enabled || self.throttle_interval_millis == 0 {
            return None;
        }
        let ms = self.throttle_interval_millis as f64;
        let ms = if self.throttle_random_enabled {
            ms * (0.5 + rand01.clamp(0.0, 1.0))
        } else {
            ms
        };
        Some(Duration::from_millis(ms.round() as u64))
    }
}

/// When the pool may start its next request.
#[derive(Default, Debug)]
pub struct PoolClock {
    /// Earliest start of the next request (delay between requests).
    pub next_start: Option<Instant>,
    /// No request starts before this (automatic throttling).
    pub backoff_until: Option<Instant>,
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
        self.next_start = interval.map(|d| now + d);
        Duration::ZERO
    }

    /// Record an answer's status.
    pub fn observe(&mut self, now: Instant, status: u16, options: &PoolOptions) {
        if options.backs_off_on(status) {
            self.backoff_until = Some(now + THROTTLE_DELAY);
        }
    }
}

/// The status code of a raw HTTP response.
pub fn status_of(resp: &[u8]) -> Option<u16> {
    let line = resp.split(|b| *b == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?;
    line.split_whitespace().nth(1)?.parse().ok()
}

const POOL_KEYS: [&str; 10] = [
    "auto_backoff",
    "auto_backoff_after_429_status_returned",
    "auto_backoff_after_503_status_returned",
    "concurrent_request_limit",
    "concurrent_request_limit_enabled",
    "custom_auto_backoff_status_codes",
    "custom_auto_backoff_status_codes_enabled",
    "name",
    "throttle_interval_enabled",
    "throttle_interval_millis",
];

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
    let default = serde_json::json!({
        "auto_backoff": pool.auto_backoff,
        "auto_backoff_after_429_status_returned": pool.auto_backoff_after_429_status_returned,
        "auto_backoff_after_503_status_returned": pool.auto_backoff_after_503_status_returned,
        "concurrent_request_limit": limit,
        "concurrent_request_limit_enabled": pool.concurrent_request_limit_enabled,
        "custom_auto_backoff_status_codes": pool.custom_auto_backoff_status_codes,
        "custom_auto_backoff_status_codes_enabled": pool.custom_auto_backoff_status_codes_enabled,
        "name": "Default resource pool",
        "throttle_interval_enabled": pool.throttle_interval_enabled,
        "throttle_interval_millis": pool.throttle_interval_millis,
        "throttle_random_enabled": pool.throttle_random_enabled,
    });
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
        // Kept for export; scan tasks use the default pool (the import's
        // not-applied list names a non-empty list).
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
    for key in d.keys() {
        if !POOL_KEYS.contains(&key.as_str()) && key != "throttle_random_enabled" {
            notes.push(format!(
                "unsupported setting `resource_pools.default_resource_pool.{key}` ignored"
            ));
        }
    }
    let path = |k: &str| format!("resource_pools.default_resource_pool.{k}");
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
    true
}

/// The scan pool's settings and start clock (a tool-state slot of
/// `Shared`): read by the scan request pool in `scan_send`.
#[derive(Default)]
pub struct PoolState {
    options: std::sync::Mutex<PoolOptions>,
    clock: std::sync::Mutex<PoolClock>,
    /// Woken when the settings change, to cut a start wait short.
    changed: std::sync::Condvar,
}

crate::net::tool_slot!(
    /// [`PoolState`] as a tool-state slot of `Shared`.
    pub PoolStateSlot(PoolState)
);

/// A resource pool a task made for itself (a live task's "Create new
/// resource pool").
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

crate::net::tool_slot!(
    /// Each task's own pool, by scan task id.
    OwnPools(webprobe_support::sync::Mutex<std::collections::HashMap<u64, OwnPool>>)
);

/// Scan task `id` sends through a pool of its own.
pub fn set_task_pool(shared: &crate::net::Shared, id: u64, pool: &NewPool) {
    let own = OwnPool {
        state: PoolStateSlot::default(),
        permits: ScanPermitsSlot::default(),
        limit: pool.limit.clamp(1, crate::net::MAX_SCAN_CONCURRENCY),
    };
    own.state.set_options(pool.options.clone());
    let pools: OwnPools = shared.tool_state.get_or_insert();
    pools.lock().insert(id, own);
}

/// Scan task `id` has ended: its pool goes.
pub fn drop_task_pool(shared: &crate::net::Shared, id: u64) {
    let pools: OwnPools = shared.tool_state.get_or_insert();
    pools.lock().remove(&id);
}

/// The own pool of the task this thread works for.
fn own_pool(shared: &crate::net::Shared) -> Option<OwnPool> {
    let id = shared.scan.run().id;
    let pools: OwnPools = shared.tool_state.get_or_insert();
    pools.lock().get(&id).cloned()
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
        *self.options.lock().unwrap_or_else(|e| e.into_inner()) = options;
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

    /// Wait until the next request may start (the delay between requests
    /// and any back-off), or until `stopped` says so. The options are read
    /// afresh each round, so a delay set while this waits is kept (#1477).
    pub fn wait_for_start(&self, stopped: impl Fn() -> bool) {
        let mut clock = self.clock.lock().unwrap_or_else(|e| e.into_inner());
        while !stopped() {
            let interval = self.options().interval(rand::random::<f64>());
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

pub(crate) fn pooled_with(
    shared: &crate::net::Shared,
    ctx: &crate::net::SendContext,
    https: bool,
    host: &str,
    port: u16,
    raw: &[u8],
) -> crate::net::Upstream {
    let give_up = ctx.restores.then(|| Instant::now() + RESTORE_WAIT);
    let _permit = scan_permits(shared).acquire_until(shared, give_up);
    // A stopped scan is let past a full pool so its stop never hangs; it
    // must not then send, or a cancel would put requests on the wire over
    // the pool's limit.
    if !ctx.restores
        && shared
            .scan
            .run()
            .stop
            .load(std::sync::atomic::Ordering::SeqCst)
    {
        return crate::net::Upstream::default();
    }
    let up = if https {
        crate::net::send_tls_raw_with(shared, ctx, host, port, raw, None)
    } else {
        crate::net::send_raw_with(shared, ctx, host, port, raw, None)
    };
    if let Some(resp) = &up.resp {
        run_pool_state(shared).observe(resp);
    }
    up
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
        let mut places = self.places();
        let turn = places.next_turn;
        places.next_turn += 1;
        places.waiting.push_back(turn);
        loop {
            let limit = if state.options().concurrent_request_limit_enabled {
                run_concurrency(shared)
            } else {
                crate::net::MAX_SCAN_CONCURRENCY
            };
            let is_next = places.waiting.front() == Some(&turn) && places.in_flight < limit;
            if is_next || give_up.map_or_else(stopped, |at| Instant::now() >= at) {
                places.waiting.retain(|t| *t != turn);
                places.in_flight += 1;
                break;
            }
            places = self
                .freed
                .wait_timeout(places, std::time::Duration::from_millis(100))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        // The one behind may have a place too.
        if !places.waiting.is_empty() {
            self.freed.notify_all();
        }
        drop(places);
        // The place is held by the permit from here, so a stop or a panic
        // while waiting for the clock gives it back.
        let permit = ScanPermit { pool: self.clone() };
        state.wait_for_start(stopped);
        permit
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
}
