// Shared networking vocabulary (L8, issue #38): the suite's timeouts and
// bounded DNS resolution. Moved from core net::types / net::send so modules
// that only need these (upstream) no longer pull the net module (and its
// cycle) into their graph.
//
// The timeouts are Burp's project-level `connections.timeouts` (Settings >
// Network > Connections > Timeouts). They are set once per process from the
// open project (one project per process, as in Burp), and a scan or crawl
// task can override the connect and normal timeouts for the sends its own
// thread makes (`*_project_option_overrides` in a scan configuration).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use std::sync::{Arc, Condvar, Mutex};

/// Burp's defaults (ProjectDefaults.json `connections.timeouts`), in ms.
pub const CONNECT_TIMEOUT_MS: u64 = 120000;
pub const READ_TIMEOUT_MS: u64 = 120000;
/// How long a successful lookup is reused before it is made again.
pub const DNS_TIMEOUT_MS: u64 = 300000;
/// How long a failed lookup is reused before it is tried again.
pub const FAILED_DNS_TIMEOUT_MS: u64 = 60000;
pub const OPEN_ENDED_TIMEOUT_MS: u64 = 10000;

/// The longest a single lookup is waited for. Burp has no setting for this;
/// the system resolver gives up long before it.
const LOOKUP_WAIT_MS: u64 = 300000;

/// `connections.timeouts` in Burp's key names and units (ms). Zero means
/// never time out (for the two DNS values: never look the name up again).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timeouts {
    #[serde(default = "d_connect")]
    pub connect_timeout: u64,
    #[serde(default = "d_normal")]
    pub normal_timeout: u64,
    #[serde(default = "d_open")]
    pub open_ended_response_timeout: u64,
    #[serde(default = "d_dns")]
    pub domain_name_resolution_timeout: u64,
    #[serde(default = "d_failed")]
    pub failed_domain_name_resolution_timeout: u64,
}

fn d_connect() -> u64 {
    CONNECT_TIMEOUT_MS
}
fn d_normal() -> u64 {
    READ_TIMEOUT_MS
}
fn d_open() -> u64 {
    OPEN_ENDED_TIMEOUT_MS
}
fn d_dns() -> u64 {
    DNS_TIMEOUT_MS
}
fn d_failed() -> u64 {
    FAILED_DNS_TIMEOUT_MS
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            connect_timeout: CONNECT_TIMEOUT_MS,
            normal_timeout: READ_TIMEOUT_MS,
            open_ended_response_timeout: OPEN_ENDED_TIMEOUT_MS,
            domain_name_resolution_timeout: DNS_TIMEOUT_MS,
            failed_domain_name_resolution_timeout: FAILED_DNS_TIMEOUT_MS,
        }
    }
}

impl Timeouts {
    /// Read Burp's `connections.timeouts` object; absent or non-numeric
    /// keys keep their default. A negative value is "never" (zero), as a
    /// blank field is in Burp.
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let o = v.as_object()?;
        let mut t = Timeouts::default();
        let get = |k: &str, slot: &mut u64| {
            if let Some(n) = o.get(k) {
                if let Some(u) = n.as_u64() {
                    *slot = u;
                } else if n.as_i64().is_some() || n.is_null() {
                    *slot = 0;
                }
            }
        };
        get("connect_timeout", &mut t.connect_timeout);
        get("normal_timeout", &mut t.normal_timeout);
        get(
            "open_ended_response_timeout",
            &mut t.open_ended_response_timeout,
        );
        get(
            "domain_name_resolution_timeout",
            &mut t.domain_name_resolution_timeout,
        );
        get(
            "failed_domain_name_resolution_timeout",
            &mut t.failed_domain_name_resolution_timeout,
        );
        Some(t)
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or_default()
    }
}

static CONNECT: AtomicU64 = AtomicU64::new(CONNECT_TIMEOUT_MS);
static NORMAL: AtomicU64 = AtomicU64::new(READ_TIMEOUT_MS);
static OPEN_ENDED: AtomicU64 = AtomicU64::new(OPEN_ENDED_TIMEOUT_MS);
static DNS: AtomicU64 = AtomicU64::new(DNS_TIMEOUT_MS);
static FAILED_DNS: AtomicU64 = AtomicU64::new(FAILED_DNS_TIMEOUT_MS);

/// The project's timeouts as in force now.
pub fn project_timeouts() -> Timeouts {
    Timeouts {
        connect_timeout: CONNECT.load(Ordering::Relaxed),
        normal_timeout: NORMAL.load(Ordering::Relaxed),
        open_ended_response_timeout: OPEN_ENDED.load(Ordering::Relaxed),
        domain_name_resolution_timeout: DNS.load(Ordering::Relaxed),
        failed_domain_name_resolution_timeout: FAILED_DNS.load(Ordering::Relaxed),
    }
}

/// Put the project's timeouts in force (project load, options import, the
/// settings page). The DNS cache is emptied, so new lifetimes apply at once.
pub fn set_project_timeouts(t: Timeouts) {
    CONNECT.store(t.connect_timeout, Ordering::Relaxed);
    NORMAL.store(t.normal_timeout, Ordering::Relaxed);
    OPEN_ENDED.store(t.open_ended_response_timeout, Ordering::Relaxed);
    DNS.store(t.domain_name_resolution_timeout, Ordering::Relaxed);
    FAILED_DNS.store(t.failed_domain_name_resolution_timeout, Ordering::Relaxed);
    *cache_lock() = None;
}

/// A scan or crawl task's own (connect, normal) timeouts in ms
/// (`*_project_option_overrides`); None keeps the project's. The engine
/// carries them on its send context and passes them down explicitly.
pub type TaskOverrides = (Option<u64>, Option<u64>);

/// No task overrides: the project's timeouts.
pub const PROJECT: TaskOverrides = (None, None);

/// The project's connect timeout, in ms (0 = never).
pub fn connect_timeout_ms() -> u64 {
    connect_timeout_ms_for(PROJECT)
}

/// The project's normal (read and write) timeout, in ms (0 = never).
pub fn read_timeout_ms() -> u64 {
    read_timeout_ms_for(PROJECT)
}

/// The connect timeout for a send with `task`'s overrides, in ms
/// (0 = never).
pub fn connect_timeout_ms_for(task: TaskOverrides) -> u64 {
    task.0.unwrap_or_else(|| CONNECT.load(Ordering::Relaxed))
}

/// The normal (read and write) timeout for a send with `task`'s
/// overrides, in ms (0 = never).
pub fn read_timeout_ms_for(task: TaskOverrides) -> u64 {
    task.1.unwrap_or_else(|| NORMAL.load(Ordering::Relaxed))
}

/// The open-ended response timeout, in ms (0 = never).
pub fn open_ended_timeout_ms() -> u64 {
    OPEN_ENDED.load(Ordering::Relaxed)
}

/// A timeout in ms as a socket timeout: zero is none (wait for ever).
pub fn socket_timeout(ms: u64) -> Option<Duration> {
    (ms > 0).then(|| Duration::from_millis(ms))
}

/// A timeout in ms as a wait: zero is a very long one (a day), for code
/// that needs a bound to compute a deadline with.
pub fn wait(ms: u64) -> Duration {
    if ms == 0 {
        Duration::from_secs(86400)
    } else {
        Duration::from_millis(ms)
    }
}

/// One row of Settings > Network > Connections > Hostname resolution
/// overrides, in Burp's key names (`dns.hostname_resolution`): requests to
/// `hostname` connect to `ip_address` instead of what DNS answers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostnameOverride {
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub ip_address: String,
}

fn d_true() -> bool {
    true
}

impl HostnameOverride {
    /// The address this row sends its host to, when the row is on and
    /// names one.
    pub fn address(&self) -> Option<std::net::IpAddr> {
        let ip = self.ip_address.trim();
        let ip = ip
            .strip_prefix('[')
            .and_then(|i| i.strip_suffix(']'))
            .unwrap_or(ip);
        (self.enabled && !self.hostname.trim().is_empty())
            .then(|| ip.parse().ok())
            .flatten()
    }
}

/// Which addresses of a name are tried first (Settings > Network > DNS,
/// Burp's project option `dns.lookup_policy`). A preference only reorders:
/// a name with no address of the preferred family still connects.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LookupPolicy {
    #[default]
    #[serde(rename = "use_system_default")]
    SystemDefault,
    #[serde(rename = "prefer_ipv4")]
    PreferIpv4,
    #[serde(rename = "prefer_ipv6")]
    PreferIpv6,
}

static LOOKUP_POLICY: AtomicU8 = AtomicU8::new(0);

/// The project's address preference as in force now.
pub fn lookup_policy() -> LookupPolicy {
    match LOOKUP_POLICY.load(Ordering::Relaxed) {
        1 => LookupPolicy::PreferIpv4,
        2 => LookupPolicy::PreferIpv6,
        _ => LookupPolicy::SystemDefault,
    }
}

/// Put the project's address preference in force. It applies to cached
/// lookups too, since the order is made as an answer is handed out.
pub fn set_lookup_policy(policy: LookupPolicy) {
    LOOKUP_POLICY.store(policy as u8, Ordering::Relaxed);
}

/// `addrs` with the preferred family first; the resolver's order is kept
/// within each family.
pub fn prefer(
    mut addrs: Vec<std::net::SocketAddr>,
    policy: LookupPolicy,
) -> Vec<std::net::SocketAddr> {
    match policy {
        LookupPolicy::SystemDefault => {}
        LookupPolicy::PreferIpv4 => addrs.sort_by_key(|a| !a.is_ipv4()),
        LookupPolicy::PreferIpv6 => addrs.sort_by_key(|a| !a.is_ipv6()),
    }
    addrs
}

/// Forget every cached lookup; how many there were.
pub fn clear_cache() -> usize {
    cache_lock().take().map_or(0, |m| m.len())
}

static OVERRIDES: Mutex<Vec<HostnameOverride>> = Mutex::new(Vec::new());

fn overrides_lock() -> std::sync::MutexGuard<'static, Vec<HostnameOverride>> {
    OVERRIDES.lock().unwrap_or_else(|p| p.into_inner())
}

/// The project's hostname resolution overrides as in force now.
pub fn hostname_overrides() -> Vec<HostnameOverride> {
    overrides_lock().clone()
}

/// Put the project's hostname resolution overrides in force (project load,
/// options import, the settings page).
pub fn set_hostname_overrides(rows: Vec<HostnameOverride>) {
    *overrides_lock() = rows;
}

/// The address a host is overridden to: the first enabled row naming it,
/// compared without case and without a trailing dot.
pub fn overridden(host: &str) -> Option<std::net::IpAddr> {
    let host = host.trim_end_matches('.');
    overrides_lock()
        .iter()
        .filter(|row| {
            row.hostname
                .trim()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(host)
        })
        .find_map(HostnameOverride::address)
}

type Lookup = Result<Vec<std::net::SocketAddr>, String>;

/// Lookups by (host, port), with when they were made.
type Cache = Option<HashMap<(String, u16), (Instant, Lookup)>>;
static CACHE: Mutex<Cache> = Mutex::new(None);

/// The cache, also after a panic while it was held (it holds only lookups).
fn cache_lock() -> std::sync::MutexGuard<'static, Cache> {
    CACHE.lock().unwrap_or_else(|p| p.into_inner())
}

/// Whether a cached lookup made at `at` may still be used: a successful
/// one for the domain name resolution timeout, a failed one for the failed
/// domain name resolution timeout (zero: for ever).
fn fresh(at: Instant, ok: bool) -> bool {
    let ttl = if ok {
        DNS.load(Ordering::Relaxed)
    } else {
        FAILED_DNS.load(Ordering::Relaxed)
    };
    ttl == 0 || at.elapsed() < Duration::from_millis(ttl)
}

/// A lookup that did not finish (a timeout, the resolver's "try again") is
/// not cached: the name may well exist. Windows says it in the user's
/// language, so its number (WSATRY_AGAIN) counts too.
fn transient(e: &str) -> bool {
    let lower = e.to_ascii_lowercase();
    let known = [
        "timed out",
        "temporary failure",
        "try again",
        "eai_again",
        "os error 11002",
    ];
    known.iter().any(|t| lower.contains(t))
}

/// Resolve a host, reusing an earlier lookup for as long as the project's
/// DNS timeouts allow. `timeout_ms` bounds the wait for one lookup.
pub fn resolve(host: &str, port: u16, timeout_ms: u64) -> Lookup {
    if let Some(ip) = overridden(host) {
        return Ok(vec![std::net::SocketAddr::new(ip, port)]);
    }
    let key = (host.to_ascii_lowercase(), port);
    let cached = cache_lock().as_ref().and_then(|m| m.get(&key)).cloned();
    if let Some((at, r)) = cached
        && fresh(at, r.is_ok())
    {
        return r.map(|a| prefer(a, lookup_policy()));
    }
    let r = lookup(host, port, timeout_ms);
    let cacheable = match &r {
        Ok(addrs) => !addrs.is_empty(),
        Err(e) => !transient(e),
    };
    if cacheable {
        let mut cache = cache_lock();
        let map = cache.get_or_insert_with(HashMap::new);
        // A bound on the cache: a crawl of many hosts must not grow it
        // without end.
        if map.len() >= 4096 {
            map.retain(|_, (at, r)| fresh(*at, r.is_ok()));
            if map.len() >= 4096 {
                map.clear();
            }
        }
        map.insert(key, (Instant::now(), r.clone()));
    }
    r.map(|a| prefer(a, lookup_policy()))
}

/// The wait for one lookup when the caller names none.
pub fn lookup_wait_ms() -> u64 {
    LOOKUP_WAIT_MS
}

/// A lookup under way. Whoever asks for the same name meanwhile waits for
/// its answer instead of starting another one.
#[derive(Default)]
struct Running {
    answer: Mutex<Option<Lookup>>,
    there: Condvar,
}

/// The lookups under way, by (host, port).
type AllRunning = Option<HashMap<(String, u16), Arc<Running>>>;
static RUNNING: Mutex<AllRunning> = Mutex::new(None);

fn running_lock() -> std::sync::MutexGuard<'static, AllRunning> {
    RUNNING.lock().unwrap_or_else(|p| p.into_inner())
}

/// Hands a lookup's answer to those who wait when it is dropped: also when
/// its thread could not be started or ended early.
struct Ending {
    key: (String, u16),
    run: Arc<Running>,
    answer: Lookup,
}

impl Drop for Ending {
    fn drop(&mut self) {
        if let Some(all) = running_lock().as_mut() {
            all.remove(&self.key);
        }
        let answer = std::mem::replace(&mut self.answer, Err(String::new()));
        *self.run.answer.lock().unwrap_or_else(|p| p.into_inner()) = Some(answer);
        self.run.there.notify_all();
    }
}

fn lookup(host: &str, port: u16, timeout_ms: u64) -> Lookup {
    lookup_by(host, port, timeout_ms, |host, port| {
        use std::net::ToSocketAddrs;
        match (host, port).to_socket_addrs() {
            Ok(it) => Ok(it.collect()),
            Err(e) => Err(format!("dns {host}: {e}")),
        }
    })
}

/// [`lookup`], asking with `ask` when no lookup of this name is under way.
fn lookup_by(
    host: &str,
    port: u16,
    timeout_ms: u64,
    ask: impl FnOnce(&str, u16) -> Lookup + Send + 'static,
) -> Lookup {
    let key = (host.to_ascii_lowercase(), port);
    let (run, first) = {
        let mut all = running_lock();
        let all = all.get_or_insert_with(HashMap::new);
        match all.get(&key) {
            Some(run) => (run.clone(), false),
            None => {
                let run = Arc::new(Running::default());
                all.insert(key.clone(), run.clone());
                (run, true)
            }
        }
    };
    if first {
        let asked = host.to_string();
        let ending = Ending {
            key,
            run: run.clone(),
            // Worded as a passing error (`transient`), so it is not cached.
            answer: Err(format!("dns {host}: the lookup did not run, try again")),
        };
        // Without a thread the closure is dropped, and `ending` with it.
        let _ = crate::util::try_spawn_named("net", move || {
            let mut ending = ending;
            ending.answer = ask(&asked, port);
        });
    }
    let answer = run.answer.lock().unwrap_or_else(|p| p.into_inner());
    let (answer, _) = run
        .there
        .wait_timeout_while(answer, wait(timeout_ms), |a| a.is_none())
        .unwrap_or_else(|p| p.into_inner());
    answer
        .clone()
        .unwrap_or_else(|| Err(format!("dns {host}: timed out after {timeout_ms} ms")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burp_timeouts_read_with_defaults_and_never() {
        let t = Timeouts::from_json(&serde_json::json!({
            "connect_timeout": 5000,
            "normal_timeout": -1,
            "open_ended_response_timeout": null
        }))
        .unwrap();
        assert_eq!(t.connect_timeout, 5000);
        assert_eq!(t.normal_timeout, 0);
        assert_eq!(t.open_ended_response_timeout, 0);
        assert_eq!(t.domain_name_resolution_timeout, DNS_TIMEOUT_MS);
        assert_eq!(Timeouts::from_json(&t.to_json()), Some(t));
    }

    #[test]
    fn an_enabled_override_answers_instead_of_dns() {
        let row = |enabled, hostname: &str, ip: &str| HostnameOverride {
            enabled,
            hostname: hostname.into(),
            ip_address: ip.into(),
        };
        set_hostname_overrides(vec![
            row(false, "off.override.invalid", "192.0.2.1"),
            row(true, "bad.override.invalid", "not an address"),
            row(true, "On.Override.Invalid", "192.0.2.7"),
            row(true, "six.override.invalid", "[2001:db8::1]"),
        ]);
        assert_eq!(overridden("off.override.invalid"), None);
        assert_eq!(overridden("bad.override.invalid"), None);
        assert_eq!(
            resolve("on.override.invalid.", 8443, 1000),
            Ok(vec!["192.0.2.7:8443".parse().unwrap()])
        );
        assert_eq!(
            overridden("six.override.invalid"),
            Some("2001:db8::1".parse().unwrap())
        );
        set_hostname_overrides(Vec::new());
        assert_eq!(overridden("on.override.invalid"), None);
        // Burp's row shape; a row without `enabled` is on.
        let read: Vec<HostnameOverride> = serde_json::from_value(serde_json::json!([
            {"enabled": false, "hostname": "a.example", "ip_address": "10.0.0.1"},
            {"hostname": "b.example", "ip_address": "10.0.0.2"}
        ]))
        .unwrap();
        assert!(!read[0].enabled && read[1].enabled);
    }

    #[test]
    fn a_preferred_family_is_tried_first_and_the_other_is_kept() {
        let addrs: Vec<std::net::SocketAddr> = ["[::1]:80", "127.0.0.1:80", "[::2]:80"]
            .iter()
            .map(|a| a.parse().unwrap())
            .collect();
        let order = |p| {
            prefer(addrs.clone(), p)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            order(LookupPolicy::PreferIpv4),
            ["127.0.0.1:80", "[::1]:80", "[::2]:80"]
        );
        assert_eq!(
            order(LookupPolicy::PreferIpv6),
            ["[::1]:80", "[::2]:80", "127.0.0.1:80"]
        );
        assert_eq!(prefer(addrs.clone(), LookupPolicy::SystemDefault), addrs);
        // Burp's names.
        assert_eq!(
            serde_json::to_value(LookupPolicy::SystemDefault).unwrap(),
            "use_system_default"
        );
    }

    #[test]
    fn a_cleared_cache_makes_the_next_lookup_ask_again() {
        let old: std::net::SocketAddr = "192.0.2.9:80".parse().unwrap();
        cache_lock().get_or_insert_with(HashMap::new).insert(
            ("cleared.invalid".to_string(), 80),
            (Instant::now(), Ok(vec![old])),
        );
        assert_eq!(resolve("cleared.invalid", 80, 1000), Ok(vec![old]));
        assert!(clear_cache() >= 1);
        assert_ne!(resolve("cleared.invalid", 80, 1000), Ok(vec![old]));
    }

    /// #1793: one lookup answers everybody who asks for the name meanwhile.
    #[test]
    fn lookups_of_one_name_run_once() {
        let address: std::net::SocketAddr = "192.0.2.5:80".parse().unwrap();
        let (answer, wait_for_it) = std::sync::mpsc::channel::<()>();
        // The first asker gives up at once; its lookup goes on.
        let first = lookup_by("once.invalid", 80, 1, move |_, _| {
            let _ = wait_for_it.recv();
            Ok(vec![address])
        });
        assert!(first.unwrap_err().contains("timed out"));
        let second = std::thread::spawn(|| {
            lookup_by("Once.Invalid", 80, 60_000, |_, _| {
                Err("asked again".to_string())
            })
        });
        // Another port is another lookup.
        let other = lookup_by("once.invalid", 81, 60_000, |_, _| Ok(Vec::new()));
        assert_eq!(other, Ok(Vec::new()));
        // Asked while the first one runs, so this waits for its answer.
        let third = lookup_by("once.invalid", 80, 1, |_, _| Err("asked again".into()));
        assert!(third.unwrap_err().contains("timed out"));
        while Arc::strong_count(
            running_lock()
                .as_ref()
                .and_then(|all| all.get(&("once.invalid".to_string(), 80)))
                .expect("the first lookup runs"),
        ) < 3
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        answer.send(()).unwrap();
        assert_eq!(second.join().unwrap(), Ok(vec![address]));
    }

    /// A lookup that ends without an answer says so, and does not hold the
    /// name.
    #[test]
    fn a_lookup_that_did_not_run_is_a_passing_error() {
        let lost = lookup_by("lost.invalid", 80, 60_000, |_, _| panic!("a test panic"));
        assert!(transient(&lost.unwrap_err()));
        let again = lookup_by("lost.invalid", 80, 60_000, |_, _| Ok(Vec::new()));
        assert_eq!(again, Ok(Vec::new()));
    }

    #[test]
    fn zero_is_no_socket_timeout() {
        assert_eq!(socket_timeout(0), None);
        assert_eq!(socket_timeout(5), Some(Duration::from_millis(5)));
    }
}

/// The end of the chain of aliases that starts at `name`, from (owner,
/// target) pairs in any order. None when `name` has no alias among them. A
/// chain that goes in a circle ends after a few steps.
pub fn alias_chain_end(name: &str, aliases: &[(String, String)]) -> Option<String> {
    let tidy = |n: &str| n.trim_end_matches('.').to_ascii_lowercase();
    let mut end = tidy(name);
    let mut found = false;
    for _ in 0..8 {
        match aliases.iter().find(|(owner, _)| tidy(owner) == end) {
            Some((_, target)) => (end, found) = (tidy(target), true),
            None => break,
        }
    }
    (found && !end.is_empty()).then_some(end)
}

/// The alias (CNAME) of `name`, asked of Windows' own DNS client, which
/// knows the DNS servers in use (#2298). The system's name lookup gives no
/// alias for a name that has no address. None when the name has no alias or
/// the question could not be asked.
#[cfg(windows)]
pub fn windows_alias(name: &str) -> Option<String> {
    use windows_sys::Win32::NetworkManagement::Dns::{
        DNS_QUERY_STANDARD, DNS_RECORDA, DNS_RECORDW, DNS_TYPE_CNAME, DnsFree, DnsFreeRecordList,
        DnsQuery_W,
    };
    if name.is_empty() || name.contains('\0') {
        return None;
    }
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut records: *mut DNS_RECORDA = std::ptr::null_mut();
    // SAFETY: `wide` ends in a zero and lives through the call, and
    // `records` is a place for the list the system makes.
    let status = unsafe {
        DnsQuery_W(
            wide.as_ptr(),
            DNS_TYPE_CNAME,
            DNS_QUERY_STANDARD,
            std::ptr::null_mut(),
            &mut records,
            std::ptr::null_mut(),
        )
    };
    if records.is_null() {
        return None;
    }
    let mut aliases = Vec::new();
    if status == 0 {
        // The wide form of the list: `DnsQuery_W` fills it with wide text.
        let mut at = records.cast::<DNS_RECORDW>();
        // No answer has more records than this.
        for _ in 0..64 {
            // SAFETY: `at` is null or a record of the list, which is the
            // system's and unchanged until `DnsFree` below.
            let Some(record) = (unsafe { at.as_ref() }) else {
                break;
            };
            if record.wType == DNS_TYPE_CNAME {
                // SAFETY: a CNAME record holds the alias in `Data.CNAME`,
                // and both texts are null or end in a zero.
                let pair = unsafe {
                    (
                        wide_text(record.pName),
                        wide_text(record.Data.CNAME.pNameHost),
                    )
                };
                aliases.push(pair);
            }
            at = record.pNext;
        }
    }
    // SAFETY: `records` came from `DnsQuery_W` and is freed once.
    unsafe { DnsFree(records.cast(), DnsFreeRecordList) };
    alias_chain_end(name, &aliases)
}

/// A wide text of the system as a string; empty for null. At most the
/// length of a DNS name is read.
///
/// # Safety
/// `text` is null or points to wide characters that end in a zero.
#[cfg(windows)]
unsafe fn wide_text(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: the caller says the text ends in a zero; reading stops there.
    while len < 256 && unsafe { *text.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` characters before the zero were just read.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) })
}

#[cfg(test)]
mod alias_tests {
    use super::alias_chain_end;

    #[test]
    fn a_chain_of_aliases_is_followed_to_its_end() {
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        let chain = [
            pair("A.corp.test.", "b.corp.test"),
            pair("shop.corp.test", "a.corp.test"),
        ];
        let end = alias_chain_end("Shop.corp.test", &chain);
        assert_eq!(end.as_deref(), Some("b.corp.test"));
        assert_eq!(alias_chain_end("other.corp.test", &chain), None);
        assert_eq!(alias_chain_end("shop.corp.test", &[]), None);
        // A circle ends.
        let circle = [pair("a.test", "b.test"), pair("b.test", "a.test")];
        assert!(alias_chain_end("a.test", &circle).is_some());
    }
}
