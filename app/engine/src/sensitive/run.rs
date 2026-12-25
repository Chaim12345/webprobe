//! Running the rules: over the history on demand, and over new traffic as
//! it is recorded. Both read the history with a cursor, a batch at a time,
//! on a worker; neither holds the history's lock while a rule runs.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex, Weak};
use std::time::{Duration, Instant};

use webprobe_session::history::{Cursor, ProxyHistory, Row};
use webprobe_support::issues::{ScanEvidence, ScanIssue};
use webprobe_support::sync::Mutex;

use super::{Compiled, Hit, Part, ProjectSensitive, RuleError, Scanner, current, store};
use crate::net::Shared;

/// Most finds kept in the list; the count goes on past it.
pub const MATCHES_MAX: usize = 20_000;
/// Rows read from the history in one step.
const BATCH: usize = 64;
/// How often the follower looks for new rows.
const FOLLOW_EVERY: Duration = Duration::from_millis(400);
/// How long a row may wait for its response before it is read without.
const RESPONSE_WAIT: Duration = Duration::from_secs(30);

/// Where exchanges are kept: the history, and the items only the site map
/// has (what a crawl or a scan fetched, when those are not put into the
/// history).
fn stores(shared: &Shared) -> [&ProxyHistory; 2] {
    [&shared.history, &shared.crawl.items]
}

/// One find, as the list shows it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Match {
    /// The item it was found in: of the history, or of the site map alone.
    pub id: u64,
    pub site_map_only: bool,
    pub rule: String,
    pub severity: String,
    pub url: String,
    pub part: Part,
    pub value: String,
}

/// What the slot keeps of runs.
#[derive(Default)]
pub(super) struct State {
    /// Behind an `Arc`, so a window that reads it each frame copies nothing.
    matches: Mutex<Arc<Vec<Match>>>,
    /// (rule, place, value) of every find so far, so that a second run over
    /// the same history adds nothing. A place is a URL without its query.
    seen: Mutex<HashSet<u64>>,
    total: AtomicUsize,
    /// A follower thread is running.
    following: AtomicBool,
    /// Rules the follower left out as slow, each with the reason.
    left_out: Mutex<Vec<(String, String)>>,
    /// Wakes the follower when the section changes.
    changed: (StdMutex<u64>, Condvar),
    /// What the follower has still to do: rows it has not read, and rows
    /// whose response it is waiting for. For [`settle`].
    behind: AtomicUsize,
}

/// The finds so far, oldest first, and how many there were in all (more
/// than are kept, past [`MATCHES_MAX`]).
pub fn matches(shared: &Shared) -> (Arc<Vec<Match>>, usize) {
    let slot = store(shared);
    let list = slot.run.matches.lock().clone();
    (list, slot.run.total.load(Ordering::SeqCst))
}

/// Rules the follower of new traffic left out as slow.
pub fn left_out_live(shared: &Shared) -> Vec<(String, String)> {
    store(shared).run.left_out.lock().clone()
}

/// Forget every find (another project was opened, or the user said so).
pub fn clear(shared: &Shared) {
    let slot = store(shared);
    *slot.run.matches.lock() = Arc::default();
    slot.run.seen.lock().clear();
    slot.run.total.store(0, Ordering::SeqCst);
    slot.run.left_out.lock().clear();
}

fn key(rule: &str, url: &str, value: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    (rule, url, value).hash(&mut h);
    h.finish()
}

/// What every issue of this tool is named after.
const ISSUE_PREFIX: &str = "Sensitive data: ";

fn issue_name(rule: &str) -> String {
    format!("{ISSUE_PREFIX}{rule}")
}

/// What tells one issue of a rule on a host from another: the rule and a
/// digest of the value. It is saved with the project, so the digest is
/// SHA-256, which does not change with the compiler; the value itself is
/// not in it.
fn ident(rule: &str, value: &str) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(value.as_bytes());
    format!(
        "{rule}:{}",
        webprobe_support::util::hex_encode(&digest[..8])
    )
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The exchange a row holds, as the rules need it.
struct Exchange {
    id: u64,
    site_map_only: bool,
    https: bool,
    host: String,
    port: u16,
    path: String,
    request: webprobe_support::body::Body,
    response: Option<webprobe_support::body::Body>,
}

impl Exchange {
    /// The exchange of a row the rules read: not a request of an audit,
    /// which is the scanner's own payload and its echo, hundreds to a page.
    fn of(row: &Row, store: usize) -> Option<Self> {
        if row.source == webprobe_support::hist::HistSource::Scanner {
            return None;
        }
        Some(Exchange {
            id: row.id,
            site_map_only: store == 1,
            https: row.https,
            host: row.host().to_string(),
            port: row.port,
            path: row.path().to_string(),
            request: row.request(),
            response: row.response(),
        })
    }

    /// The URL without its query: where a find is, for the list.
    fn place(&self) -> String {
        let url = self.url();
        url.split(['?', '#']).next().unwrap_or("").to_string()
    }

    fn url(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        let default = if self.https { 443 } else { 80 };
        if self.port == default {
            format!("{scheme}://{}{}", self.host, self.path)
        } else {
            format!("{scheme}://{}:{}{}", self.host, self.port, self.path)
        }
    }
}

/// Take the finds of one exchange into the list, and into the issues unless
/// the section says not to. How many were new.
fn record(shared: &Shared, section: &ProjectSensitive, e: &Exchange, hits: Vec<Hit>) -> usize {
    if hits.is_empty() {
        return 0;
    }
    let slot = store(shared);
    let (url, place) = (e.url(), e.place());
    let mut new = Vec::new();
    {
        let mut seen = slot.run.seen.lock();
        for hit in hits {
            if seen.insert(key(&hit.rule, &place, &hit.value)) {
                new.push(hit);
            }
        }
    }
    if new.is_empty() {
        return 0;
    }
    slot.run.total.fetch_add(new.len(), Ordering::SeqCst);
    {
        let mut held = slot.run.matches.lock();
        let room = MATCHES_MAX.saturating_sub(held.len());
        let list = Arc::make_mut(&mut held);
        list.extend(new.iter().take(room).map(|hit| Match {
            id: e.id,
            site_map_only: e.site_map_only,
            rule: hit.rule.clone(),
            severity: hit.severity.clone(),
            url: url.clone(),
            part: hit.part,
            value: hit.value.clone(),
        }));
    }
    if !section.no_issues {
        let path = e.path.split('?').next().unwrap_or("").to_string();
        // A value on every page of a host is one issue, at the first page
        // it was on: also after the project was saved and opened again,
        // so the issues themselves are what is looked at.
        let mut known: HashSet<(String, String)> = shared
            .issues
            .lock()
            .iter()
            .filter(|i| i.host == e.host && i.name.starts_with(ISSUE_PREFIX))
            .map(|i| (i.name.clone(), i.ident.clone()))
            .collect();
        let issues: Vec<ScanIssue> = new
            .iter()
            .filter(|hit| known.insert((issue_name(&hit.rule), ident(&hit.rule, &hit.value))))
            .map(|hit| {
                // The find itself is not in the issue's text: the text goes
                // into reports and exports as it is. The evidence marks it.
                let shown = crate::js_recon::mask(&hit.value);
                let in_response = matches!(hit.part, Part::ResponseHeaders | Part::ResponseBody);
                let marks: Vec<(usize, usize)> = hit.range.into_iter().collect();
                let evidence = ScanEvidence::new(&e.request, e.response.as_deref());
                let evidence = if in_response {
                    evidence.marked(&[], &marks)
                } else {
                    evidence.marked(&marks, &[])
                };
                ScanIssue {
                    id: 0,
                    sev: hit.severity.clone(),
                    name: issue_name(&hit.rule),
                    host: e.host.clone(),
                    path: path.clone(),
                    detail: format!(
                        "<p>The sensitive data rule <b>{}</b> matched in the {}: <b>{}</b> ({} characters; the middle is hidden here, and the whole of it in reports).</p>",
                        escape(&hit.rule),
                        hit.part.label().to_ascii_lowercase(),
                        escape(&shown),
                        hit.value.chars().count(),
                    ),
                    false_positive: false,
                    confidence: "Firm".into(),
                    ts: webprobe_support::util::now_secs(),
                    type_id: 0,
                    evidence: vec![evidence],
                    insertion_point: String::new(),
                    ident: ident(&hit.rule, &hit.value),
                    base_url: None,
                }
            })
            .collect();
        crate::scan::add_issues(shared, issues);
    }
    new.len()
}

/// Stop, and how far a run over the history is.
#[derive(Default)]
pub struct RunControl {
    pub stop: AtomicBool,
    /// Exchanges read so far, and how many there were at the start.
    pub done: AtomicUsize,
    pub total: AtomicUsize,
    /// New finds so far.
    pub found: AtomicUsize,
}

/// What a run over the history came to.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct RunSummary {
    pub exchanges: usize,
    /// Finds that were not known before.
    pub new_matches: usize,
    pub rules: usize,
    /// Rules that do not compile, each with the reason.
    pub problems: Vec<(String, String)>,
    /// Rules left out part of the way as slow, each with the reason.
    pub left_out: Vec<(String, String)>,
    pub stopped: bool,
}

impl RunSummary {
    pub fn sentence(&self) -> String {
        let mut text = webprobe_support::util::plurals(format!(
            "{} new find(s) in {} exchange(s) with {} rule(s)",
            self.new_matches, self.exchanges, self.rules
        ));
        if self.stopped {
            text.push_str(", stopped before the end");
        }
        text.push('.');
        for (name, why) in self.problems.iter().chain(&self.left_out) {
            text.push_str(&format!(" Rule \"{name}\": {why}."));
        }
        text
    }
}

/// Run the rules in force over the whole history.
pub fn run_history(shared: &Arc<Shared>, control: &RunControl) -> RunSummary {
    run_history_with(shared, &|_, _, _, _| true, control)
}

/// [`run_history`] over the exchanges `wanted` picks by protocol, host,
/// port and path (one site, one branch).
pub fn run_history_with(
    shared: &Arc<Shared>,
    wanted: &dyn Fn(bool, &str, u16, &str) -> bool,
    control: &RunControl,
) -> RunSummary {
    store(shared).update(|s| s.used = true);
    let section = current(shared);
    let compiled = Arc::new(Compiled::of(&section.rules()));
    let mut summary = RunSummary {
        rules: compiled.len(),
        problems: compiled.problems.clone(),
        ..Default::default()
    };
    let mut scanner = Scanner::new(compiled);
    let total: usize = stores(shared).iter().map(|s| s.len()).sum();
    control.total.store(total, Ordering::SeqCst);
    'stores: for (which, items) in stores(shared).into_iter().enumerate() {
        let mut at = Cursor::default();
        // A store changing under the run starts it again; finds already
        // taken are not taken twice. Not for ever, though.
        let mut restarts = 0;
        loop {
            if control.stop.load(Ordering::SeqCst) {
                summary.stopped = true;
                break 'stores;
            }
            let batch = items.read_some(&mut at, BATCH, |row| Exchange::of(row, which));
            let Some(batch) = batch else {
                restarts += 1;
                if restarts > 3 {
                    break;
                }
                continue;
            };
            if batch.is_empty() {
                break;
            }
            for e in &batch {
                if control.stop.load(Ordering::SeqCst) {
                    break;
                }
                control.done.fetch_add(1, Ordering::SeqCst);
                let in_scope = !section.in_scope_only
                    || shared
                        .scope
                        .lock()
                        .in_scope_exchange(e.https, &e.host, e.port, &e.path);
                if !in_scope || !wanted(e.https, &e.host, e.port, &e.path) {
                    continue;
                }
                summary.exchanges += 1;
                let hits = scanner.scan(&e.request, e.response.as_deref());
                let new = record(shared, &section, e, hits);
                summary.new_matches += new;
                control.found.fetch_add(new, Ordering::SeqCst);
            }
        }
    }
    summary.left_out = scanner.left_out();
    shared.wake();
    summary
}

/// The follower of new traffic: reads rows as they are added, and waits
/// for a row's response before it runs the rules on it.
struct Follower {
    /// How far each store is read.
    at: [Cursor; 2],
    /// Rows read before their response came: store, id and when.
    waiting: Vec<(usize, u64, Instant)>,
    /// The revision of the section the scanner was made for.
    revision: u64,
    scanner: Option<Scanner>,
}

impl Follower {
    fn step(&mut self, shared: &Arc<Shared>) {
        let slot = store(shared);
        let section = slot.section();
        let revision = super::revision(shared);
        if self.scanner.is_none() || self.revision != revision {
            self.scanner = Some(Scanner::new(Arc::new(Compiled::of(&section.rules()))));
            self.revision = revision;
            slot.run.left_out.lock().clear();
        }
        let Some(scanner) = self.scanner.as_mut() else {
            return;
        };
        let mut ready: Vec<Exchange> = Vec::new();
        // Rows that were waiting for their response.
        let now = Instant::now();
        self.waiting.retain(|(which, id, since)| {
            let late = now.duration_since(*since) > RESPONSE_WAIT;
            match stores(shared)[*which].row(*id) {
                Some(row) if row.response().is_some() || late => {
                    ready.extend(Exchange::of(&row, *which));
                    false
                }
                Some(_) => true,
                None => false,
            }
        });
        // New rows.
        let mut unread = 0;
        for (which, items) in stores(shared).into_iter().enumerate() {
            let new = items
                .read_some(&mut self.at[which], BATCH * 4, |row| {
                    Exchange::of(row, which)
                })
                .unwrap_or_else(|| {
                    // Another history took this one's place (a project was
                    // opened): what it holds is not new traffic.
                    let _ = items.read_new(&mut self.at[which], |_| None::<()>);
                    self.waiting.retain(|(w, ..)| *w != which);
                    Vec::new()
                });
            for e in new {
                if e.response.is_some() {
                    ready.push(e);
                } else {
                    self.waiting.push((which, e.id, now));
                }
            }
            unread += items.unread(&self.at[which]).unwrap_or(1);
        }
        for e in &ready {
            let in_scope = !section.in_scope_only
                || shared
                    .scope
                    .lock()
                    .in_scope_exchange(e.https, &e.host, e.port, &e.path);
            if in_scope {
                let hits = scanner.scan(&e.request, e.response.as_deref());
                record(shared, &section, e, hits);
            }
        }
        let left_out = scanner.left_out();
        if !left_out.is_empty() {
            *slot.run.left_out.lock() = left_out;
        }
        slot.run
            .behind
            .store(unread + self.waiting.len(), Ordering::SeqCst);
        if !ready.is_empty() {
            shared.wake();
        }
    }
}

/// Wait until the follower of new traffic has read everything recorded so
/// far, or `at_most` has passed. For a run that is about to list or save
/// its issues. True when nothing is left (or nothing follows).
pub fn settle(shared: &Arc<Shared>, at_most: Duration) -> bool {
    let slot = store(shared);
    let until = Instant::now() + at_most;
    let (lock, changed) = &slot.run.changed;
    loop {
        if !slot.run.following.load(Ordering::SeqCst) {
            return true;
        }
        // One more step of the follower from here on has seen every row
        // there is now.
        slot.run.behind.store(usize::MAX, Ordering::SeqCst);
        let mut held = lock.lock().unwrap_or_else(|e| e.into_inner());
        *held += 1;
        changed.notify_all();
        let tick = Duration::from_millis(50);
        let mut waited = Duration::ZERO;
        while slot.run.behind.load(Ordering::SeqCst) == usize::MAX && waited < FOLLOW_EVERY * 3 {
            held = changed
                .wait_timeout(held, tick)
                .unwrap_or_else(|e| e.into_inner())
                .0;
            waited += tick;
        }
        drop(held);
        if slot.run.behind.load(Ordering::SeqCst) == 0 {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
    }
}

/// Start following new traffic if the section says so and nothing follows
/// yet. The follower begins at the end of the history as it is now, ends
/// when "live" is switched off or the session is gone, and can be started
/// again.
pub fn follow_new_traffic(shared: &Arc<Shared>) {
    let slot = store(shared);
    // Wake a follower that runs, so that it sees the change at once.
    {
        let (lock, changed) = &slot.run.changed;
        *lock.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        changed.notify_all();
    }
    if !slot.section().live || slot.run.following.swap(true, Ordering::SeqCst) {
        return;
    }
    slot.update(|s| s.used = true);
    let weak: Weak<Shared> = Arc::downgrade(shared);
    // What is recorded now was there before "live": not new traffic.
    let mut at = [Cursor::default(), Cursor::default()];
    for (which, items) in stores(shared).into_iter().enumerate() {
        let _ = items.read_new(&mut at[which], |_| None::<()>);
    }
    webprobe_support::util::spawn_named("sensitive-live", move || {
        let mut follower = Follower {
            at,
            waiting: Vec::new(),
            revision: 0,
            scanner: None,
        };
        loop {
            let Some(shared) = weak.upgrade() else {
                return;
            };
            let slot = store(&shared);
            if !slot.section().live {
                slot.run.following.store(false, Ordering::SeqCst);
                // Switched on again in this very moment: go on.
                if !slot.section().live || slot.run.following.swap(true, Ordering::SeqCst) {
                    return;
                }
            }
            // What the wake counter is now: a change that comes while this
            // step works is not slept through.
            let seen = *slot.run.changed.0.lock().unwrap_or_else(|e| e.into_inner());
            follower.step(&shared);
            drop(shared);
            let (lock, changed) = &slot.run.changed;
            let held = lock.lock().unwrap_or_else(|e| e.into_inner());
            if *held == seen {
                let _ = changed
                    .wait_timeout(held, FOLLOW_EVERY)
                    .unwrap_or_else(|e| e.into_inner());
            }
        }
    });
}

/// Put a rule file in force, with the two switches a command line gives:
/// follow new traffic, and read only what is in scope.
pub fn apply_file(
    shared: &Arc<Shared>,
    text: &str,
    live: bool,
    in_scope_only: bool,
) -> Result<usize, RuleError> {
    let rules = super::parse_rules(text)?;
    let count = rules.len();
    store(shared).update(|s| {
        s.rules = Some(rules);
        s.live = live;
        s.in_scope_only = in_scope_only;
    });
    follow_new_traffic(shared);
    Ok(count)
}
