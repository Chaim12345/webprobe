//! AR-05: live passive audits off the proxy connection threads.
//!
//! `start_proxy` starts one worker that drains a bounded queue of recorded
//! exchanges. With no worker, or a full queue, the recording thread audits
//! the exchange itself, as before. The state lives in a tool-state slot,
//! so `Shared` gains no field (ADR 0002).
use super::*;

/// Entries the queue holds before the proxy thread audits its own exchange
/// instead (backpressure, never a dropped audit).
pub const LIVE_AUDIT_QUEUE: usize = 256;

/// Exchanges kept for the live tasks while task execution is paused; the
/// oldest goes first.
pub const HELD_MAX: usize = 10_000;

/// Traffic that the live tasks take once task execution runs again.
pub(crate) enum Held {
    /// A Proxy item for the built-in live audit, by its number in history.
    Proxy(u64, SendContext),
    /// An exchange of `tool` for the live tasks the user added.
    Added(String, Box<HistEntry>, SendContext),
}

#[derive(Default)]
struct HeldTraffic {
    /// What came while task execution was paused.
    waiting: std::collections::VecDeque<Held>,
    /// What was let go by a resume; each counts as pending.
    released: std::collections::VecDeque<Held>,
    dropped: usize,
}

#[derive(Default)]
pub struct LiveAudit {
    /// Present once a worker is running. Each entry travels with the send
    /// context captured where it was recorded (AR-04), so the worker's
    /// passive checks send as that context, not as a contextless thread.
    queue: Mutex<Option<std::sync::mpsc::SyncSender<(HistEntry, SendContext)>>>,
    /// Entries queued or being audited, with the signal for `wait_idle`.
    pending: (std::sync::Mutex<usize>, std::sync::Condvar),
    held: Mutex<HeldTraffic>,
}

/// The engine's live-audit state.
pub fn live_audit(shared: &Shared) -> Arc<LiveAudit> {
    shared.tool_state.get_or_insert()
}

impl LiveAudit {
    /// Install the queue a worker will drain. False when one is already
    /// installed (the receiver is then dropped by the caller).
    pub fn install_queue(
        &self,
        sender: std::sync::mpsc::SyncSender<(HistEntry, SendContext)>,
    ) -> bool {
        let mut slot = self.queue.lock();
        if slot.is_some() {
            return false;
        }
        *slot = Some(sender);
        true
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, usize> {
        self.pending
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Hand `entry` to the worker, with this thread's send context
    /// captured for it. False when there is no worker or its queue is
    /// full: the caller audits the entry itself (already on a thread
    /// carrying the right context).
    pub fn enqueue(&self, entry: &HistEntry) -> bool {
        let Some(sender) = self.queue.lock().clone() else {
            return false;
        };
        let context = SendContext::capture();
        *self.pending() += 1;
        if sender.try_send((entry.clone(), context)).is_ok() {
            return true;
        }
        self.finished_one();
        false
    }

    /// [`Self::enqueue`] for a tool's own send (#1028): the entry travels
    /// with that send's context, and a full queue waits for room instead of
    /// running the checks on the sender's thread, so the worker keeps the
    /// stateful passive checks in order. False when no worker runs.
    pub fn enqueue_wait(&self, entry: &HistEntry, context: SendContext) -> bool {
        let Some(sender) = self.queue.lock().clone() else {
            return false;
        };
        *self.pending() += 1;
        if sender.send((entry.clone(), context)).is_ok() {
            return true;
        }
        self.finished_one();
        false
    }

    /// Keep `item` until task execution runs again.
    pub(crate) fn hold(&self, item: Held) {
        let mut held = self.held.lock();
        if held.waiting.len() >= HELD_MAX {
            held.waiting.pop_front();
            held.dropped += 1;
        }
        held.waiting.push_back(item);
    }

    /// Proxy items that wait for the built-in live audit.
    pub fn held_for_audit(&self) -> usize {
        let held = self.held.lock();
        let all = held.waiting.iter().chain(&held.released);
        all.filter(|h| matches!(h, Held::Proxy(..))).count()
    }

    /// Forget what waits: another project replaces this one.
    pub fn forget_held(&self) {
        let released = {
            let mut held = self.held.lock();
            held.waiting.clear();
            held.dropped = 0;
            std::mem::take(&mut held.released).len()
        };
        (0..released).for_each(|_| self.finished_one());
    }

    /// Task execution runs: what waited is audited, by the worker or, where
    /// there is none, here.
    pub(crate) fn release(&self, shared: &Shared) {
        let (count, dropped) = {
            let mut held = self.held.lock();
            let mut waiting = std::mem::take(&mut held.waiting);
            // Counted before it can be taken, so `wait_idle` sees it.
            *self.pending() += waiting.len();
            let count = waiting.len();
            held.released.append(&mut waiting);
            (count, std::mem::take(&mut held.dropped))
        };
        if count > 0 {
            shared.log(&format!(
                "Live tasks: {count} item(s) that came in while task execution was paused are audited now"
            ));
        }
        if dropped > 0 {
            shared.log(&format!(
                "Live tasks: {dropped} older item(s) are not audited; {HELD_MAX} are kept during a pause"
            ));
        }
        if self.queue.lock().is_none() {
            while self.run_released(shared) {}
        }
    }

    /// Run the live tasks over the next released exchange; false when there
    /// is none.
    fn run_released(&self, shared: &Shared) -> bool {
        let Some(next) = self.held.lock().released.pop_front() else {
            return false;
        };
        contained(|| match next {
            Held::Proxy(id, context) => {
                // Deleted meanwhile: nothing to audit.
                if let Some(entry) = shared.history.get(id) {
                    let _context = context.install();
                    check(shared, &entry);
                }
            }
            Held::Added(tool, entry, context) => {
                live_tasks::run_added(shared, &tool, &entry, |entry| {
                    let _context = context.install();
                    check(shared, entry);
                });
            }
        });
        self.finished_one();
        true
    }

    /// The worker finished (or gave up on) one queued entry.
    pub fn finished_one(&self) {
        let mut n = self.pending();
        *n = n.saturating_sub(1);
        if *n == 0 {
            self.pending.1.notify_all();
        }
    }

    /// Wait until every queued live audit has finished, at most `timeout`.
    /// True when the queue is idle. Anything that reads the issue list
    /// right after traffic (a report, a save, a test) calls this first.
    pub fn wait_idle(&self, timeout: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut n = self.pending();
        while *n > 0 {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return false;
            }
            n = self
                .pending
                .1
                .wait_timeout(n, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
        true
    }
}

fn check(shared: &Shared, entry: &HistEntry) {
    if let Some(hooks) = scan_hooks() {
        let issues = hooks.passive_check_live(shared, entry);
        hooks.add_passive_issues(shared, issues);
    }
}

/// Run `audit`; a check that panics must not leave `wait_idle` waiting.
fn contained(audit: impl FnOnce()) {
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(audit)).is_err() {
        webprobe_support::notice::toast(
            webprobe_support::notice::Level::Warn,
            "a live passive check panicked on one exchange; auditing continues",
        );
    }
}

/// Start the worker that runs live passive audits. One worker, so stateful
/// checks still see exchanges in the order they were recorded. Idempotent.
/// The worker holds only a weak handle and ends when the engine is dropped.
pub fn start_passive_worker(shared: &Arc<Shared>) {
    let (tx, rx) = std::sync::mpsc::sync_channel(LIVE_AUDIT_QUEUE);
    let state = live_audit(shared);
    if !state.install_queue(tx) {
        return;
    }
    let weak = Arc::downgrade(shared);
    webprobe_support::util::spawn_contained("passive-audit", move || {
        loop {
            {
                let Some(shared) = weak.upgrade() else { break };
                if !shared.scan.engine_paused.load(Ordering::SeqCst) {
                    // Older than what the queue has. An item held just as
                    // the pause ended is found here too.
                    if !state.held.lock().waiting.is_empty() {
                        state.release(&shared);
                    }
                    crawl_drain_queue(&shared);
                }
                while state.run_released(&shared) {}
            }
            match rx.recv_timeout(std::time::Duration::from_secs(1)) {
                Ok((entry, context)) => {
                    let Some(shared) = weak.upgrade() else { break };
                    let _context = context.install();
                    contained(|| check(&shared, &entry));
                    state.finished_one();
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if weak.strong_count() == 0 {
                        break;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AR-05: with no worker an audit is not queued; with one, entries
    /// queue up to the cap, the next one is handed back to the caller, and
    /// `wait_idle` returns once the worker has finished them.
    #[test]
    fn live_audit_queue_hands_back_when_absent_or_full_and_reports_idle() {
        let state = LiveAudit::default();
        let entry = HistEntry::default();
        assert!(!state.enqueue(&entry), "no worker: the caller audits");
        assert!(state.wait_idle(std::time::Duration::from_millis(1)));
        let (tx, rx) = std::sync::mpsc::sync_channel(2);
        assert!(state.install_queue(tx));
        let (again, _keep) = std::sync::mpsc::sync_channel(1);
        assert!(!state.install_queue(again), "one queue only");
        let _tool = tool_scope("Proxy");
        assert!(state.enqueue(&entry));
        assert!(state.enqueue(&entry));
        assert!(!state.enqueue(&entry), "full: the caller audits");
        assert!(!state.wait_idle(std::time::Duration::from_millis(20)));
        let got: Vec<_> = rx.try_iter().collect();
        assert_eq!(got.len(), 2);
        for (_, ctx) in &got {
            let _installed = ctx.install();
            assert_eq!(SendContext::capture(), *ctx);
            assert_eq!(TOOL.with(|t| t.get()), Some("Proxy"));
        }
        state.finished_one();
        state.finished_one();
        assert!(state.wait_idle(std::time::Duration::from_millis(1)));
    }
}
