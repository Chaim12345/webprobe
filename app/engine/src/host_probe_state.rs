//! Host-probe admission and attempts, separate from stored-input pairing.
//! A failed exchange is never retried by another item in the same scope.
use crate::net::Shared;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};
use webprobe_support::dedup::ScanDedup;
use webprobe_support::sync::Mutex;

const MAX_KEYS: usize = 4096;

/// The scan's host admission state, kept in the tool-state slot for this
/// type (not a `Shared` field).
#[derive(Clone, Default)]
pub struct HostAdmissionSlot {
    inner: Arc<HostAdmission>,
}

impl std::ops::Deref for HostAdmissionSlot {
    type Target = HostAdmission;
    fn deref(&self) -> &HostAdmission {
        &self.inner
    }
}

/// `shared`'s host admission state.
pub fn host_admission(shared: &Shared) -> HostAdmissionSlot {
    shared.tool_state.get_or_insert()
}

#[derive(Default)]
pub struct HostAdmission(
    pub Mutex<Admissions>,
    #[cfg(test)] pub Mutex<Weak<crate::scan_lifecycle::Coordinator>>,
);
/// Each scan task's run has its own admission (#1428): Burp runs a
/// task's per-host requests in each of two audits that overlap. The
/// session claims are shared, so a host probe one task completed is not
/// repeated by a later task (Burp 2026.7.1, `per-host-per-task` capture).
#[derive(Default)]
pub struct Admissions {
    runs: HashMap<u64, Admission>,
    pub session: Arc<SessionClaims>,
}

impl Admissions {
    /// Run `run`'s admission (0: the default run).
    pub fn of(&mut self, run: u64) -> &mut Admission {
        let session = self.session.clone();
        self.runs.entry(run).or_insert_with(|| Admission {
            session,
            ..Admission::default()
        })
    }
}

#[derive(Default)]
pub struct Admission {
    batch: Option<Arc<AttemptScope>>,
    active: Weak<AttemptScope>,
    batch_leases: usize,
    lease_overflow: bool,
    session: Arc<SessionClaims>,
}
pub struct AttemptScope {
    /// Tells one logical run from another.
    pub id: u64,
    /// Sticky logical-run identity. Only accepted scope construction makes a
    /// new false value; resetting legacy UI state cannot revive this owner.
    #[cfg(test)] // Experimental token until unified production lifecycle wiring.
    cancelled: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub terminal: Mutex<Option<crate::scan_lifecycle::Finish>>,
    pub dedup: Arc<ScanDedup>,
    attempted: Mutex<HashSet<String>>,
    session: Arc<SessionClaims>,
}
impl AttemptScope {
    /// Cancel this exact logical owner. Safe to retain on bounded resolver
    /// jobs and check both before enqueueing and before lookup starts.
    #[cfg(test)]
    pub fn cancel(&self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Inherited-only check: callers must retain the accepted Arc, never
    /// replace it by looking up whichever owner Shared publishes later.
    #[cfg(test)]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn new(dedup: Arc<ScanDedup>, session: Arc<SessionClaims>) -> Arc<Self> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Arc::new(Self {
            id: NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            #[cfg(test)]
            cancelled: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            terminal: Mutex::new(None),
            dedup,
            session,
            attempted: Mutex::new(HashSet::new()),
        })
    }

    /// A scope of its own, for a run that is no scan's: what other scans
    /// already probed does not keep it from running, nor it them.
    pub(crate) fn detached() -> Arc<Self> {
        Self::new(Arc::default(), Arc::default())
    }
}
#[derive(Default)]
pub struct SessionClaims(Mutex<HashMap<String, Claim>>);
enum Claim {
    Pending(Weak<AttemptScope>),
    Complete,
}
pub enum Acquire {
    Acquired(HostClaim),
    Suppressed,
    Complete,
    Capacity,
}
pub struct HostClaim {
    scope: Arc<AttemptScope>,
    key: String,
}
impl AttemptScope {
    pub fn acquire(self: &Arc<Self>, key: String) -> Acquire {
        // Fixed order: session then scope. Neither lock is held during I/O.
        let mut session = self.session.0.lock();
        let mut attempted = self.attempted.lock();
        if matches!(session.get(&key), Some(Claim::Complete)) {
            return Acquire::Complete;
        }
        if attempted.contains(&key) {
            return Acquire::Suppressed;
        }
        if key.len() > 1024 || attempted.len() >= MAX_KEYS {
            return Acquire::Capacity;
        }
        // A claim another scope holds and has not completed does not
        // suppress this one: Burp runs the per-host requests in both of two
        // audits that overlap (#1428). Within one scope `attempted` does.
        if !session.contains_key(&key) && session.len() >= MAX_KEYS {
            return Acquire::Capacity;
        }
        attempted.insert(key.clone());
        session.insert(key.clone(), Claim::Pending(Arc::downgrade(self)));
        Acquire::Acquired(HostClaim {
            scope: self.clone(),
            key,
        })
    }
}
impl HostClaim {
    pub fn complete(self) {
        let mut session = self.scope.session.0.lock();
        if matches!(session.get(&self.key), Some(Claim::Pending(w)) if w.ptr_eq(&Arc::downgrade(&self.scope)))
        {
            session.insert(self.key.clone(), Claim::Complete);
        }
    }
}
impl Drop for HostClaim {
    fn drop(&mut self) {
        let mut session = self.scope.session.0.lock();
        if matches!(session.get(&self.key), Some(Claim::Pending(w)) if w.ptr_eq(&Arc::downgrade(&self.scope)))
        {
            session.remove(&self.key);
        }
        // The attempt stays in scope.attempted, even after failure or panic.
    }
}
/// Keeps the capture alive through guard release, including panic unwind.
pub struct AuditOwner {
    _guard: webprobe_scan_state::scan_run::ScanGuard,
    _scope: Arc<AttemptScope>,
}
/// Admission and the scope/dedup pair are captured before the baseline.
pub fn admit(shared: &Arc<Shared>) -> Option<(AuditOwner, Arc<AttemptScope>)> {
    let slot = host_admission(shared);
    let mut all = slot.0.lock();
    let admission = all.of(shared.scan.current_task());
    let guard = webprobe_scan_state::scan_run::try_claim(&shared.scan)?;
    let scope = admission
        .batch
        .clone()
        .unwrap_or_else(|| AttemptScope::new(shared.scan_dedup(), admission.session.clone()));
    admission.active = Arc::downgrade(&scope);
    Some((
        AuditOwner {
            _guard: guard,
            _scope: scope.clone(),
        },
        scope,
    ))
}
pub struct BatchOwner {
    /// The run the batch was opened in (#1428).
    run: u64,
    scope: Arc<AttemptScope>,
    closed: std::sync::atomic::AtomicBool,
}
pub fn open_batch(shared: &Arc<Shared>, fresh_crawl: bool) -> BatchOwner {
    let slot = host_admission(shared);
    let mut all = slot.0.lock();
    let run = shared.scan.current_task();
    let admission = all.of(run);
    if let Some(scope) = admission.batch.clone() {
        shared.log("Host probes incomplete/deferred: nested or overlapping batch shares the active attempt scope");
        if admission.batch_leases == usize::MAX {
            shared.log("Host probes incomplete/deferred: batch lease capacity exhausted; scope remains retained");
            admission.lease_overflow = true;
            return BatchOwner {
                run,
                scope,
                closed: std::sync::atomic::AtomicBool::new(true),
            };
        }
        admission.batch_leases += 1;
        return BatchOwner {
            run,
            scope,
            closed: std::sync::atomic::AtomicBool::new(false),
        };
    }
    let scope = if let Some(active) = admission.active.upgrade() {
        shared.log("Host probes incomplete/deferred: batch overlaps a captured audit scope; sharing attempts without resetting session claims");
        active
    } else {
        if fresh_crawl {
            shared.reset_scan_dedup();
            // Completed session claims survive new crawls. Only run attempts reset.
        }
        AttemptScope::new(shared.scan_dedup(), admission.session.clone())
    };
    admission.batch = Some(scope.clone());
    admission.batch_leases = 1;
    BatchOwner {
        run,
        scope,
        closed: std::sync::atomic::AtomicBool::new(false),
    }
}
pub fn close_batch(shared: &Shared, owner: &BatchOwner) {
    if owner.closed.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let slot = host_admission(shared);
    let mut all = slot.0.lock();
    let admission = all.of(owner.run);
    if admission
        .batch
        .as_ref()
        .is_some_and(|s| Arc::ptr_eq(s, &owner.scope))
    {
        if admission.lease_overflow {
            return;
        } // Fail closed: never evict an uncounted live owner.
        admission.batch_leases -= 1;
        if admission.batch_leases == 0 {
            admission.batch = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn claimed(s: &Arc<AttemptScope>, k: &str) -> HostClaim {
        match s.acquire(k.into()) {
            Acquire::Acquired(c) => c,
            _ => panic!("expected claim"),
        }
    }
    #[test]
    fn admission_overlap_rejection_stale_close_and_next_explicit_run() {
        let shared = Shared::new();
        let (guard, first) = admit(&shared).unwrap();
        assert!(admit(&shared).is_none());
        let batch = open_batch(&shared, true);
        assert!(Arc::ptr_eq(&first, &batch.scope));
        assert!(Arc::ptr_eq(&first.dedup, &shared.scan_dedup()));
        let nested = open_batch(&shared, true);
        close_batch(&shared, &nested);
        let c = claimed(&first, "unknown");
        drop(c);
        assert!(matches!(
            first.acquire("unknown".into()),
            Acquire::Suppressed
        ));
        drop(guard);
        let (guard, sibling) = admit(&shared).unwrap();
        assert!(Arc::ptr_eq(&first, &sibling));
        drop(guard);
        close_batch(&shared, &batch);
        let (guard, next) = admit(&shared).unwrap();
        assert!(!Arc::ptr_eq(&first, &next));
        let c = claimed(&next, "unknown");
        c.complete();
        // An old scope's owner cannot clear a new scope or its completion.
        close_batch(&shared, &batch);
        assert!(matches!(next.acquire("unknown".into()), Acquire::Complete));
        drop(guard);
        drop(next);
        let (_, third) = admit(&shared).unwrap();
        assert!(matches!(third.acquire("unknown".into()), Acquire::Complete));
    }
    #[test]
    fn simultaneous_claims_have_one_owner_and_capacity_fails_closed() {
        let shared = Shared::new();
        let (_, scope) = admit(&shared).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(9));
        let wins = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut threads = Vec::new();
        for _ in 0..8 {
            let s = scope.clone();
            let b = barrier.clone();
            let w = wins.clone();
            threads.push(std::thread::spawn(move || {
                b.wait();
                if let Acquire::Acquired(_c) = s.acquire("same".into()) {
                    w.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }));
        }
        barrier.wait();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(wins.load(std::sync::atomic::Ordering::SeqCst), 1);
        let mut set = scope.attempted.lock();
        for n in 0..MAX_KEYS {
            set.insert(format!("limit{n}"));
        }
        drop(set);
        assert!(matches!(
            scope.acquire("overflow".into()),
            Acquire::Capacity
        ));
    }
}

#[cfg(test)]
mod more_tests {
    use super::*;
    #[test]
    fn outer_close_cannot_end_nested_scope_and_capture_precedes_first_probe() {
        let shared = Shared::new();
        let (guard, scope) = admit(&shared).unwrap();
        let prior = shared.scan_dedup();
        let outer = open_batch(&shared, true);
        assert!(Arc::ptr_eq(&scope, &outer.scope));
        assert!(Arc::ptr_eq(&prior, &shared.scan_dedup()));
        let nested = open_batch(&shared, true);
        close_batch(&shared, &outer);
        drop(guard);
        let (g, still) = admit(&shared).unwrap();
        assert!(Arc::ptr_eq(&scope, &still));
        drop(g);
        close_batch(&shared, &nested);
        drop(scope);
        drop(still);
        drop(outer);
        drop(nested);
        let fresh = open_batch(&shared, true);
        assert!(!Arc::ptr_eq(&prior, &fresh.scope.dedup));
        close_batch(&shared, &fresh);
        assert!(
            shared
                .events
                .lock()
                .iter()
                .any(|e| e.contains("incomplete/deferred"))
        );
    }
    #[test]
    fn completed_session_claim_survives_a_later_fresh_crawl() {
        let shared = Shared::new();
        let (owner, scope) = admit(&shared).unwrap();
        match scope.acquire("completed".into()) {
            Acquire::Acquired(c) => c.complete(),
            _ => panic!(),
        }
        drop(owner);
        drop(scope);
        let crawl = open_batch(&shared, true);
        assert!(matches!(
            crawl.scope.acquire("completed".into()),
            Acquire::Complete
        ));
        close_batch(&shared, &crawl);
    }
    #[test]
    fn lease_overflow_pins_scope_instead_of_reopening() {
        let shared = Shared::new();
        let first = open_batch(&shared, false);
        host_admission(&shared).0.lock().of(0).batch_leases = usize::MAX;
        let overflow = open_batch(&shared, false);
        close_batch(&shared, &overflow);
        close_batch(&shared, &first);
        let slot = host_admission(&shared);
        let mut all = slot.0.lock();
        let state = all.of(0);
        assert!(state.lease_overflow);
        assert!(
            state
                .batch
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(s, &first.scope))
        );
    }
    #[test]
    fn stale_claim_drop_cannot_clear_a_different_owner() {
        let shared = Shared::new();
        let (_, old) = admit(&shared).unwrap();
        let old_claim = match old.acquire("key".into()) {
            Acquire::Acquired(c) => c,
            _ => panic!(),
        };
        // White-box hostile old-owner simulation: the only legitimate new
        // owner appears after the old attempt dies. Owner checks must still
        // defend against a delayed result/drop, independently of admission.
        let new = AttemptScope::new(old.dedup.clone(), old.session.clone());
        old.session
            .0
            .lock()
            .insert("key".into(), Claim::Pending(Arc::downgrade(&new)));
        drop(old_claim);
        assert!(
            matches!(new.session.0.lock().get("key"),Some(Claim::Pending(w)) if w.ptr_eq(&Arc::downgrade(&new)))
        );
    }
}

#[cfg(test)]
mod cancellation_identity_tests {
    use super::*;

    #[test]
    fn sticky_cancellation_belongs_to_the_exact_attempt_scope() {
        let session = Arc::new(SessionClaims::default());
        let old = AttemptScope::new(Arc::new(ScanDedup::default()), session.clone());
        let queued_job_owner = old.clone();
        assert!(!queued_job_owner.is_cancelled());
        old.cancel();
        let new = AttemptScope::new(Arc::new(ScanDedup::default()), session);
        assert!(Arc::ptr_eq(&old, &queued_job_owner));
        assert!(!Arc::ptr_eq(&old, &new));
        assert!(queued_job_owner.is_cancelled());
        assert!(!new.is_cancelled());
        old.cancel();
        assert!(old.is_cancelled());
        assert!(!new.is_cancelled());
    }
}

pub fn experimental_scope(shared: &Arc<Shared>) -> Arc<AttemptScope> {
    let slot = host_admission(shared);
    let state = slot.0.lock();
    AttemptScope::new(shared.scan_dedup(), state.session.clone())
}
