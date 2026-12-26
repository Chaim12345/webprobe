//! Collaborator ids of the active scan (N-07): the payload pool the front
//! end keeps stocked, the ids each check registered, and the matching of
//! interactions against them. One owner, so registering, pooling and
//! matching go through these methods only.
//! Burp family SCANNER_ACTIVE_CHECKS_EXTERNAL_INTERACTION.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

mod kept;
pub use kept::{Kept, SavedSession, Waiting};

use crate::collaborator::{CollaboratorState, Interaction};
use webprobe_support::issues::ScanIssue;
use webprobe_support::sync::Mutex;

/// Pending ids kept at most; the oldest are dropped beyond it (an id that
/// never sees its interaction must not be kept forever).
const MAX_PENDING: usize = 100_000;
/// How long, and how many, unclaimed interactions wait for their id: past the
/// longest a probe waits for its answer.
const EARLY_FOR: Duration = Duration::from_secs(120);
const MAX_EARLY: usize = 1000;

/// How much of the interactions seen is kept for extensions and BChecks, in
/// bytes. More than the largest batch one poll brings, so all of it is there
/// when they ask.
const MAX_OBSERVED: usize = 64 << 20;

/// The interactions seen, oldest first, and about how much memory they take.
#[derive(Default)]
struct Observed {
    list: VecDeque<Interaction>,
    bytes: usize,
}

/// One id a check embedded.
#[derive(Clone)]
struct Pending {
    id: String,
    /// The interaction that proves the check's own issue ("SMTP", "CNAME",
    /// "DNS"), or None: any interaction, raised per type as External
    /// service interaction.
    kind: Option<&'static str>,
    issue: ScanIssue,
    /// How the payload was delivered, in Burp's words (burp.Zez7.Ze: "<br><br>The
    /// payload <b>…</b> was submitted in the <b>q</b> parameter."), for the
    /// External service interaction text (burp.Zwfn.Zf).
    delivery: String,
    /// The scan task that embedded the id (see [`OobState::set_owner_source`]).
    owner: Option<u64>,
}

/// Says which scan task, if any, is registering a payload now.
type OwnerSource = Box<dyn Fn() -> Option<u64> + Send + Sync>;

#[derive(Default)]
pub struct OobState {
    /// The sessions a project keeps (see [`kept`]).
    kept: Mutex<Vec<kept::Slot>>,
    pending: Mutex<Vec<Pending>>,
    /// Interactions whose id is not pending, with when they came: a server can
    /// call out while the probe is still waiting for its answer, before the
    /// check has registered the id.
    early: Mutex<VecDeque<(Instant, Interaction)>>,
    /// Ids registered so far, and as many as the last look at `early` saw.
    registered: AtomicU64,
    looked_at: AtomicU64,
    /// "id|kind" pairs already raised as External service interaction.
    reported: Mutex<HashSet<String>>,
    /// Pre-minted (id, payload domain) pairs for scans off the UI thread.
    pool: Mutex<Vec<(String, String)>>,
    /// How many scans and extensions want payloads now ([`OobState::want`]).
    wanted: std::sync::atomic::AtomicUsize,
    /// A front end with a Collaborator keeps the pool stocked.
    supplier: AtomicBool,
    /// The pooled payload domains receive mail: a Collaborator server, or
    /// the local SMTP listener, is active (F-05, #1299). Burp runs SMTP
    /// header injection only with Collaborator enabled (burp.Zgcg).
    mail: AtomicBool,
    /// AR-06: signalled when the pool is stocked or the supplier or the
    /// request for payloads goes away, so `take` waits without polling.
    changed: (std::sync::Mutex<()>, std::sync::Condvar),
    /// Ids a waiting `take` needs: `refill` stocks at least this many.
    demand: std::sync::atomic::AtomicUsize,
    /// Interactions seen by `match_new` (the last [`MAX_OBSERVED`]), for
    /// BChecks and extensions' Collaborator clients (Montoya
    /// `getAllInteractions`).
    observed: Mutex<Observed>,
    /// Which scan task registers a payload (set once by the engine).
    owner_source: std::sync::OnceLock<OwnerSource>,
}

/// Payloads are wanted while this lives; see [`OobState::want`].
#[must_use = "payloads are wanted only while this lives"]
pub struct Wanted<'a>(&'a OobState);

impl Drop for Wanted<'_> {
    fn drop(&mut self) {
        self.0.wanted.fetch_sub(1, Ordering::SeqCst);
        self.0.signal();
    }
}

impl OobState {
    /// How to tell which scan task is registering a payload: a finding it
    /// proves later belongs to that task, whatever runs when the
    /// interaction arrives. Set once; later calls are ignored.
    pub fn set_owner_source(&self, source: impl Fn() -> Option<u64> + Send + Sync + 'static) {
        let _ = self.owner_source.set(Box::new(source));
    }

    /// Register an id a check embedded; `kind` is the interaction that
    /// proves it (None: any, raised per interaction type).
    pub fn register(&self, id: String, kind: Option<&'static str>, issue: ScanIssue) {
        self.register_delivered(id, kind, issue, String::new());
    }

    /// [`OobState::register`] with Burp's delivery sentence for the
    /// External service interaction issue an interaction of another kind
    /// raises (see [`delivery_sentence`]).
    pub fn register_delivered(
        &self,
        id: String,
        kind: Option<&'static str>,
        issue: ScanIssue,
        delivery: String,
    ) {
        let owner = self.owner_source.get().and_then(|source| source());
        let mut pending = self.pending.lock();
        pending.push(Pending {
            id,
            kind,
            issue,
            delivery,
            owner,
        });
        self.registered.fetch_add(1, Ordering::SeqCst);
        let excess = pending.len().saturating_sub(MAX_PENDING);
        pending.drain(..excess);
    }

    /// Replace the evidence of a pending id once its probe's response is in.
    pub fn set_evidence(&self, id: &str, evidence: Vec<webprobe_support::issues::ScanEvidence>) {
        if let Some(p) = self
            .pending
            .lock()
            .iter_mut()
            .find(|p| p.id == id && p.kind.is_none())
        {
            p.issue.evidence = evidence;
        }
    }

    /// (id, kind, issue) of every pending id, for tests and the Dashboard.
    pub fn pending(&self) -> Vec<(String, Option<&'static str>, ScanIssue)> {
        self.pending
            .lock()
            .iter()
            .map(|p| (p.id.clone(), p.kind, p.issue.clone()))
            .collect()
    }

    pub fn is_pending_empty(&self) -> bool {
        self.pending.lock().is_empty()
    }

    /// This process has a front end that stocks the pool.
    pub fn set_supplier(&self, on: bool) {
        self.supplier.store(on, Ordering::SeqCst);
        self.signal();
    }

    /// Wake a `take` that is waiting for the pool.
    fn signal(&self) {
        // Taking the lock orders this after a waiter's check of the pool.
        drop(
            self.changed
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        self.changed.1.notify_all();
    }

    /// Whether the pooled payloads can receive mail (set by the supplier).
    pub fn set_mail(&self, on: bool) {
        self.mail.store(on, Ordering::SeqCst);
    }

    pub fn mail(&self) -> bool {
        self.supplier.load(Ordering::SeqCst) && self.mail.load(Ordering::SeqCst)
    }

    /// Ask the supplier for payloads for as long as the answer lives. Scans
    /// run side by side: the pool is stocked until the last of them is done.
    pub fn want(&self) -> Wanted<'_> {
        self.wanted.fetch_add(1, Ordering::SeqCst);
        self.signal();
        Wanted(self)
    }

    pub fn is_wanted(&self) -> bool {
        self.wanted.load(Ordering::SeqCst) > 0
    }

    /// Block until a pool change is signalled ([`OobState::want`], a refill,
    /// [`OobState::stock`], or the supplier flag) or `timeout` elapses.
    ///
    /// `stop` is read while the wait mutex is held. A shutdown that stores
    /// `true` and then signals cannot slip between the check and the wait:
    /// either the flag is already set here, or this thread is inside the
    /// wait and the signal wakes it. Callers wait with this instead of
    /// sleeping, so a scan's `want` refills on the next wake.
    pub fn wait_for_wake(&self, timeout: Duration, stop: &AtomicBool) {
        let guard = self
            .changed
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let (guard, _) = self
            .changed
            .1
            .wait_timeout(guard, timeout)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        drop(guard);
    }

    /// Top the pool up to `high` with `mint` when it is below `low`.
    /// Below `low`, or below what a waiting `take` needs, the pool is
    /// stocked up to the larger of `high` and that need.
    pub fn refill(&self, low: usize, high: usize, mut mint: impl FnMut() -> (String, String)) {
        let need = self.demand.load(Ordering::SeqCst);
        let mut pool = self.pool.lock();
        if pool.len() < low || pool.len() < need {
            let target = high.max(need);
            while pool.len() < target {
                pool.push(mint());
            }
            drop(pool);
            self.signal();
        }
    }

    /// How many payloads [`OobState::refill`] would mint right now.
    ///
    /// A supplier uses this to build the payloads before taking the pool
    /// lock, so minting (and any lock it needs) is not nested under the pool.
    pub fn refill_count(&self, low: usize, high: usize) -> usize {
        let need = self.demand.load(Ordering::SeqCst);
        let len = self.pool_len();
        if len < low || len < need {
            high.max(need).saturating_sub(len)
        } else {
            0
        }
    }

    /// Put payloads into the pool directly (tests, headless suppliers).
    pub fn stock(&self, items: impl IntoIterator<Item = (String, String)>) {
        self.pool.lock().extend(items);
        self.signal();
    }

    pub fn pool_len(&self) -> usize {
        self.pool.lock().len()
    }

    /// Take `n` payloads, waiting up to `wait` for a supplier that was asked
    /// to stock enough. Returns what it got: fewer than `n` when the pool
    /// runs short (the caller reports the shortfall).
    pub fn take(&self, n: usize, wait: Duration) -> Vec<(String, String)> {
        let deadline = Instant::now() + wait;
        if self.pool_len() < n {
            // Tell the supplier how many are needed: its low-water refill
            // alone would never stock a request needing more than that.
            self.demand.fetch_max(n, Ordering::SeqCst);
        }
        let mut waiting = self
            .changed
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while self.supplier.load(Ordering::SeqCst) && self.is_wanted() && self.pool_len() < n {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            // Woken by a refill, a direct stock, or the supplier or the
            // request going away; the deadline bounds the wait.
            waiting = self
                .changed
                .1
                .wait_timeout(waiting, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
        drop(waiting);
        self.demand.store(0, Ordering::SeqCst);
        let mut pool = self.pool.lock();
        let k = n.min(pool.len());
        let at = pool.len() - k;
        pool.split_off(at).into_iter().rev().collect()
    }

    /// Match the interactions `collab` recorded since the last call (cheap
    /// every frame: only new ones are looked at). Returns the issues proved.
    pub fn match_new(&self, collab: &CollaboratorState) -> Vec<ScanIssue> {
        self.match_new_owned(collab)
            .into_iter()
            .map(|(issue, _)| issue)
            .collect()
    }

    /// [`OobState::match_new`] with each issue's scan task: the one that
    /// registered the payload.
    pub fn match_new_owned(&self, collab: &CollaboratorState) -> Vec<(ScanIssue, Option<u64>)> {
        let fresh = collab.take_unmatched();
        self.observe(&fresh);
        self.match_late(fresh)
    }

    /// [`OobState::match_interactions_owned`] over `fresh` and the earlier
    /// interactions no id had claimed. Those still unclaimed are kept for
    /// [`EARLY_FOR`], at most [`MAX_EARLY`] of them.
    fn match_late(&self, fresh: Vec<Interaction>) -> Vec<(ScanIssue, Option<u64>)> {
        let mut early = self.early.lock();
        early.retain(|(at, _)| at.elapsed() < EARLY_FOR);
        // Nothing new on either side: what was unclaimed still is.
        let registered = self.registered.load(Ordering::SeqCst);
        let grown = self.looked_at.swap(registered, Ordering::SeqCst) != registered;
        if fresh.is_empty() && (early.is_empty() || !grown) {
            return Vec::new();
        }
        let now = Instant::now();
        early.extend(fresh.into_iter().map(|it| (now, it)));
        let mut claimed = Vec::new();
        {
            let pending = self.pending.lock();
            let ids: HashSet<&str> = pending.iter().map(|p| p.id.as_str()).collect();
            early.retain(|(_, it)| match &it.token {
                Some(token) if ids.contains(token.as_str()) => {
                    claimed.push(it.clone());
                    false
                }
                Some(_) => true,
                None => false,
            });
        }
        let excess = early.len().saturating_sub(MAX_EARLY);
        early.drain(..excess);
        drop(early);
        self.match_interactions_owned(&claimed)
    }

    /// Keep interactions for extensions' Collaborator clients.
    pub fn observe(&self, fresh: &[Interaction]) {
        let mut observed = self.observed.lock();
        observed.bytes += fresh.iter().map(Interaction::size).sum::<usize>();
        observed.list.extend(fresh.iter().cloned());
        while observed.bytes > MAX_OBSERVED
            && let Some(oldest) = observed.list.pop_front()
        {
            observed.bytes -= oldest.size();
        }
    }

    /// The interactions whose payload id is one of `ids`.
    pub fn observed_for(&self, ids: &[String]) -> Vec<Interaction> {
        self.observed
            .lock()
            .list
            .iter()
            .filter(|i| i.token.as_ref().is_some_and(|t| ids.contains(t)))
            .cloned()
            .collect()
    }

    /// Match interactions against the pending ids. A check that names its
    /// own issue (SMTP header injection, XML injection, OS command
    /// injection) waits for one interaction of its kind. The plain
    /// external-interaction probe raises one issue per interaction type, as
    /// Burp does ("External service interaction (DNS)" and "(HTTP)", high,
    /// certain), so its id stays pending until both have been seen.
    pub fn match_interactions(&self, interactions: &[Interaction]) -> Vec<ScanIssue> {
        self.match_interactions_owned(interactions)
            .into_iter()
            .map(|(issue, _)| issue)
            .collect()
    }

    /// [`OobState::match_interactions`] with each issue's scan task.
    pub fn match_interactions_owned(
        &self,
        interactions: &[Interaction],
    ) -> Vec<(ScanIssue, Option<u64>)> {
        let mut issues = Vec::new();
        let mut pending = self.pending.lock();
        if pending.is_empty() {
            return issues;
        }
        let mut reported = self.reported.lock();
        // Where the ids of this batch are, from one pass over the pending ones:
        // there can be 100,000 of them, and as many interactions.
        let mut places: HashMap<&str, Vec<usize>> = (interactions.iter())
            .filter_map(|it| Some((it.token.as_deref()?, Vec::new())))
            .collect();
        for (at, p) in pending.iter().enumerate() {
            if let Some(places) = places.get_mut(p.id.as_str()) {
                places.push(at);
            }
        }
        // Proved in full: they wait for nothing more.
        let mut done: HashSet<usize> = HashSet::new();
        for it in interactions {
            let Some(token) = &it.token else { continue };
            let kind = it.kind().label();
            // "CNAME": a DNS lookup of type CNAME, which only the injected
            // `nslookup -q=cname` makes (burp.Zing.ZR: DNS and type 5).
            let cname = it.dns().is_some_and(|d| d.qtype == 5);
            let fits = |k: &str| k == kind || (k == "CNAME" && cname);
            let waiting: Vec<usize> = (places[token.as_str()].iter().copied())
                .filter(|at| !done.contains(at))
                .collect();
            let mut fitting = waiting.iter().copied();
            let Some(pos) = fitting.find(|at| pending[*at].kind.is_none_or(fits)) else {
                // An OS-command id that saw some other interaction (an A
                // lookup, an HTTP fetch): Burp reports External service
                // interaction for it (burp.Zfw7.Zr: not Zing.ZR -> Zuet.ZJ)
                // and keeps waiting for the CNAME.
                if let Some(p) =
                    (waiting.iter().map(|at| &pending[*at])).find(|p| p.kind == Some("CNAME"))
                    && (kind == "DNS" || kind == "HTTP")
                    && reported.insert(format!("{token}|{kind}"))
                {
                    let mut issue = p.issue.clone();
                    issue.name = format!("External service interaction ({kind})");
                    issue.sev = "high".into();
                    issue.confidence = "Certain".into();
                    issue.type_id = 0;
                    issue.detail = interaction_detail(kind, &p.delivery, it);
                    issues.push((issue, p.owner));
                }
                continue;
            };
            if pending[pos].kind.is_some() {
                done.insert(pos);
                let p = pending[pos].clone();
                let (mut issue, owner) = (p.issue, p.owner);
                issue.detail = format!(
                    "{}<br><br>Collaborator interaction observed: {}.",
                    issue.detail,
                    seen(it)
                );
                issues.push((issue, owner));
                continue;
            }
            if !reported.insert(format!("{token}|{kind}")) {
                continue;
            }
            let mut issue = pending[pos].issue.clone();
            issue.name = format!("External service interaction ({kind})");
            issue.sev = "high".into();
            issue.confidence = "Certain".into();
            issue.detail = interaction_detail(kind, &pending[pos].delivery, it);
            issues.push((issue, pending[pos].owner));
            if reported.contains(&format!("{token}|DNS"))
                && reported.contains(&format!("{token}|HTTP"))
            {
                done.insert(pos);
            }
        }
        if !done.is_empty() {
            let mut at = 0;
            pending.retain(|_| {
                at += 1;
                !done.contains(&(at - 1))
            });
        }
        issues
    }
}

/// burp.Zez7.Ze, the delivery sentence for a payload: "<br><br>The payload
/// <b>x.oast</b> was submitted in the <b>q</b> parameter." (the point in
/// Zsg0.Zj wording, `point`); `lead` names the payload ("The payload",
/// "The nslookup shell command", ...), `tail` is the payload type's own
/// ending (burp.Zez7.ZC; "." for a plain URL payload).
pub fn delivery_sentence(lead: &str, payload: &str, point: &str, tail: &str) -> String {
    format!(
        "<br><br>{lead} <b>{}</b> was submitted in the {point}{tail}",
        webprobe_support::util::html_encode(payload)
    )
}

/// burp.Zwfn.Zf: "It is possible to induce the application to perform
/// server-side DNS lookups of arbitrary domain names." + the delivery +
/// "<br><br>The application performed a DNS lookup of the specified
/// domain." (strings decoded from Zwfn.b / Zuet). WebProbe adds the
/// interaction it saw.
fn interaction_detail(kind: &str, delivery: &str, it: &Interaction) -> String {
    let (can, did) = match kind {
        "DNS" => (
            "perform server-side DNS lookups of arbitrary domain names.",
            "performed a DNS lookup of the specified domain",
        ),
        "HTTP" => (
            "perform server-side HTTP requests to arbitrary domains.",
            "performed an HTTP request to the specified domain",
        ),
        "SMTP" => (
            "send emails via SMTP to arbitrary addresses.",
            "sent an email via SMTP to the specified address",
        ),
        _ => (
            "perform server-side interactions with arbitrary domains.",
            "performed an interaction with the specified domain",
        ),
    };
    format!(
        "It is possible to induce the application to {can}{delivery}<br><br>The application {did}.<br><br>Collaborator interaction: {}.",
        seen(it)
    )
}

/// The interaction in an issue's detail. The detail is HTML and these words
/// come from whoever made the interaction, so a tag in them is text.
fn seen(it: &Interaction) -> String {
    webprobe_support::util::html_encode(&format!("{} (source {})", it.headline(), it.source))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server calls out while the probe still waits for its answer: the
    /// interaction is kept and matched once the check registers the id.
    #[test]
    fn a_call_that_beats_its_registration_is_matched_later() {
        use crate::collaborator::{DnsInteraction, InteractionDetail};
        let lookup = Interaction {
            id: 1,
            at: 1,
            source: "192.0.2.1".into(),
            token: Some("early".into()),
            detail: InteractionDetail::Dns(DnsInteraction {
                qname: "early".into(),
                qtype: 1,
                raw_query: Vec::new(),
            }),
        };
        let oob = OobState::default();
        assert!(oob.match_late(vec![lookup]).is_empty());
        let issue = ScanIssue {
            name: "SQL injection".into(),
            ..Default::default()
        };
        oob.register("early".into(), Some("DNS"), issue);
        let found = oob.match_late(Vec::new());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0.name, "SQL injection");
        assert!(oob.match_late(Vec::new()).is_empty(), "once");
    }

    /// One batch proves several ids and one of them twice; each is raised once
    /// and the others go on waiting.
    #[test]
    fn a_batch_proves_each_id_once_and_leaves_the_others_pending() {
        use crate::collaborator::{DnsInteraction, InteractionDetail};
        let oob = OobState::default();
        for (id, kind) in [("a", None), ("b", Some("DNS")), ("c", None), ("b", None)] {
            let issue = ScanIssue {
                name: format!("{id} {kind:?}"),
                ..ScanIssue::default()
            };
            oob.register(id.into(), kind, issue);
        }
        let lookup = |token: &str| Interaction {
            id: 1,
            at: 1,
            source: "192.0.2.1".into(),
            token: Some(token.into()),
            detail: InteractionDetail::Dns(DnsInteraction {
                qname: token.into(),
                qtype: 1,
                raw_query: Vec::new(),
            }),
        };
        let batch: Vec<_> = ["b", "x", "b", "b", "a", "a"].map(lookup).into();
        let raised = oob.match_interactions(&batch);
        let names: Vec<&str> = raised.iter().map(|issue| issue.name.as_str()).collect();
        let external = "External service interaction (DNS)";
        assert_eq!(names, ["b Some(\"DNS\")", external, external]);
        let left: Vec<String> = oob.pending().into_iter().map(|p| p.0).collect();
        assert_eq!(left, ["a", "c", "b"], "HTTP can still come");
    }

    #[test]
    fn what_extensions_can_ask_for_is_bounded_by_its_size() {
        use crate::collaborator::{InteractionDetail, SmtpInteraction};
        let oob = OobState::default();
        let mail = |token: &str, size: usize| Interaction {
            id: 1,
            at: 1,
            source: String::new(),
            token: Some(token.into()),
            detail: InteractionDetail::Smtp(SmtpInteraction {
                from: String::new(),
                conversation: "x".repeat(size),
            }),
        };
        let has = |token: &str| oob.observed_for(&[token.to_string()]).len();
        oob.observe(&[mail("a", 10)]);
        oob.observe(&vec![mail("b", 10); 5_000]);
        assert_eq!((has("a"), has("b")), (1, 5_000));
        oob.observe(&[mail("c", MAX_OBSERVED - 1_000)]);
        assert_eq!((has("a"), has("c")), (0, 1));
    }

    #[test]
    fn take_hands_out_what_there_is_and_waits_only_when_asked() {
        let oob = OobState::default();
        oob.stock((0..3).map(|i| (format!("t{i}"), format!("t{i}.oast.test"))));
        let t0 = Instant::now();
        assert_eq!(
            oob.take(5, Duration::from_secs(5)).len(),
            3,
            "short pool: what is there, no wait without a supplier"
        );
        assert!(t0.elapsed() < Duration::from_secs(1));
        oob.set_supplier(true);
        let _wanted = oob.want();
        let t0 = Instant::now();
        assert!(oob.take(2, Duration::from_millis(200)).is_empty());
        assert!(
            t0.elapsed() >= Duration::from_millis(150),
            "an asked supplier gets its time"
        );
        let mut n = 0;
        oob.refill(10, 20, || {
            n += 1;
            (format!("m{n}"), format!("m{n}.oast.test"))
        });
        assert_eq!(oob.pool_len(), 20);
        oob.refill(10, 20, || unreachable!("above the low mark: no refill"));
        assert_eq!(oob.take(4, Duration::ZERO).len(), 4);
        // A request needing more than the pool holds (16 of 30): the waiting
        // take's demand makes the next refill stock enough.
        let o2 = std::sync::Arc::new(OobState::default());
        o2.set_supplier(true);
        let _wanted = o2.want();
        o2.stock((0..16).map(|i| (format!("s{i}"), String::new())));
        let taker = {
            let o = o2.clone();
            std::thread::spawn(move || o.take(30, Duration::from_secs(5)).len())
        };
        while o2.demand.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut k = 0;
        o2.refill(10, 20, || {
            k += 1;
            (format!("r{k}"), String::new())
        });
        assert_eq!(taker.join().unwrap(), 30, "the demand was stocked");
    }

    /// #1836: the first of two scans to end does not stop the payloads of
    /// the other.
    #[test]
    fn payloads_are_wanted_until_the_last_scan_is_done() {
        let oob = OobState::default();
        assert!(!oob.is_wanted());
        let long = oob.want();
        let short = oob.want();
        drop(short);
        assert!(oob.is_wanted(), "the longer scan still needs them");
        drop(long);
        assert!(!oob.is_wanted());
    }

    #[test]
    fn external_interaction_text_names_the_point_as_burp_does() {
        use crate::collaborator::{DnsInteraction, InteractionDetail};
        let oob = OobState::default();
        let issue = ScanIssue {
            name: "pending".into(),
            ..Default::default()
        };
        let delivery = delivery_sentence("The payload", "abc.oast.test", "<b>q</b> parameter", ".");
        oob.register_delivered("abc".into(), None, issue.clone(), delivery);
        let kept = ScanIssue {
            detail: "The value of the q request parameter: x".into(),
            ..issue
        };
        oob.register_delivered("cmd".into(), Some("CNAME"), kept, delivery_sentence("The nslookup shell command", "nslookup -q=cname cmd.oast", "<b>q</b> parameter", ". This payload is designed to trigger a CNAME DNS lookup if the application is vulnerable to OS command injection."));
        let dns = |token: &str, qtype| Interaction {
            id: 1,
            at: 0,
            source: "192.0.2.1".into(),
            token: Some(token.into()),
            detail: InteractionDetail::Dns(DnsInteraction {
                qname: format!("{token}.oast.test"),
                qtype,
                raw_query: Vec::new(),
            }),
        };
        let got = oob.match_interactions(&[dns("abc", 1)]);
        assert!(
            got[0].detail.starts_with("It is possible to induce the application to perform server-side DNS lookups of arbitrary domain names.<br><br>The payload <b>abc.oast.test</b> was submitted in the <b>q</b> parameter.<br><br>The application performed a DNS lookup of the specified domain."),
            "{}",
            got[0].detail
        );
        // The nslookup id's A lookup (burp.Zfw7.Zr) uses the nslookup wording.
        let got = oob.match_interactions(&[dns("cmd", 1)]);
        assert!(got[0].detail.contains("The nslookup shell command <b>nslookup -q=cname cmd.oast</b> was submitted in the <b>q</b> parameter. This payload is designed"), "{}", got[0].detail);
        // A tag in what the other side sent is text (#1786).
        let mut tagged = dns("abc", 28);
        tagged.id = 2;
        if let InteractionDetail::Dns(d) = &mut tagged.detail {
            d.qname = "<b>x</b>.oast.test".into();
        }
        let shown = interaction_detail("DNS", "", &tagged);
        assert!(shown.contains("&lt;b&gt;x&lt;/b&gt;.oast.test"), "{shown}");
        assert!(shown.ends_with("(source 192.0.2.1)."), "{shown}");
        assert!(!shown.contains("<b>"), "{shown}");
        // Its CNAME keeps the check's own text and adds the interaction.
        let got = oob.match_interactions(&[dns("cmd", 5)]);
        assert!(
            got[0].detail.starts_with(
                "The value of the q request parameter: x<br><br>Collaborator interaction observed:"
            ),
            "{}",
            got[0].detail
        );
    }
}
