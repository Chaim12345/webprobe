//! Repeater's send state (N-07): which tabs wait for an answer, the
//! generation of each send, and tab ids. Kept under one lock so a cancelled
//! or superseded send can never overwrite the state of a newer one.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use webprobe_support::sync::Mutex;

#[derive(Default)]
struct State {
    /// Raised by every start and every cancel, so no two sends share one.
    generation: u64,
    /// The generation of the send in flight, by tab.
    sending: HashMap<u64, u64>,
}

impl State {
    fn is_current(&self, generation: u64) -> bool {
        self.sending.values().any(|g| *g == generation)
    }
}

pub struct RepeaterRun {
    state: Mutex<State>,
    next_tab: AtomicU64,
}

impl Default for RepeaterRun {
    fn default() -> Self {
        // Tab 1 exists from the start; new tabs count on from 2.
        RepeaterRun {
            state: Mutex::default(),
            next_tab: AtomicU64::new(2),
        }
    }
}

impl RepeaterRun {
    /// A tab id never used before (ids are never reused, so routing a late
    /// response by id cannot hit another tab).
    pub fn new_tab_id(&self) -> u64 {
        self.next_tab.fetch_add(1, Ordering::SeqCst)
    }

    /// Whether any tab waits for its answer.
    pub fn is_busy(&self) -> bool {
        !self.state.lock().sending.is_empty()
    }

    /// Whether this tab waits for its answer (#1871: each tab has its own).
    pub fn is_sending(&self, tab: u64) -> bool {
        self.state.lock().sending.contains_key(&tab)
    }

    /// How many sends have begun: `begin` raises it synchronously, so a
    /// test can tell that a send started even when the send already finished
    /// (a refused connection ends it within microseconds).
    pub fn generation(&self) -> u64 {
        self.state.lock().generation
    }

    /// Start a send for `tab`: the generation the worker must still hold when
    /// it finishes. A send of the same tab still in flight is superseded.
    pub fn begin(&self, tab: u64) -> u64 {
        let mut s = self.state.lock();
        s.generation += 1;
        let generation = s.generation;
        s.sending.insert(tab, generation);
        generation
    }

    /// Whether the send of `generation` is still in flight (not finished,
    /// cancelled or superseded).
    pub fn is_current(&self, generation: u64) -> bool {
        self.state.lock().is_current(generation)
    }

    /// Finish the send of `generation`: `write` (which puts the response into
    /// its tab) runs only if the send is still current, under this state's
    /// lock, so a Cancel cannot land between the check and the write. False
    /// when it was cancelled or superseded. Never call another `RepeaterRun`
    /// method from `write`.
    pub fn finish_with(&self, generation: u64, write: impl FnOnce()) -> bool {
        let mut s = self.state.lock();
        if !s.is_current(generation) {
            return false;
        }
        write();
        s.sending.retain(|_, g| *g != generation);
        true
    }

    /// Show progress of the send of `generation` (a streaming response so
    /// far): `write` runs only while the send is current, under this state's
    /// lock; the tab stays busy. Never call another `RepeaterRun` method
    /// from `write`.
    pub fn finish_partial(&self, generation: u64, write: impl FnOnce()) -> bool {
        let s = self.state.lock();
        if !s.is_current(generation) {
            return false;
        }
        write();
        true
    }

    /// Abandon the send of `tab`: the tab is free at once and the late
    /// response, if any, never lands. False when it had none in flight.
    pub fn cancel(&self, tab: u64) -> bool {
        let mut s = self.state.lock();
        let was = s.sending.remove(&tab).is_some();
        if was {
            s.generation += 1;
        }
        was
    }

    /// Abandon the sends of all tabs (the project is being closed).
    pub fn cancel_all(&self) {
        let mut s = self.state.lock();
        s.sending.clear();
        s.generation += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cancelled_send_cannot_finish() {
        let r = RepeaterRun::default();
        let g = r.begin(5);
        assert!(r.is_busy() && r.is_sending(5));
        assert!(r.cancel(5));
        assert!(!r.is_busy() && !r.is_sending(5));
        assert!(
            !r.finish_with(g, || unreachable!("a cancelled send writes nothing")),
            "late result dropped"
        );
        assert!(!r.cancel(5), "nothing in flight");
        let g2 = r.begin(6);
        assert!(r.is_current(g2) && !r.is_current(g));
        assert!(r.finish_with(g2, || ()));
        assert!(!r.is_busy());
        let (a, b) = (r.new_tab_id(), r.new_tab_id());
        assert!(a >= 2 && b > a);
    }

    /// #1871: a slow target keeps its own tab waiting, not the others.
    #[test]
    fn tabs_send_beside_each_other() {
        let r = RepeaterRun::default();
        let (slow, quick) = (r.begin(1), r.begin(2));
        assert!(r.finish_with(quick, || ()));
        assert!(r.is_sending(1) && !r.is_sending(2));
        assert!(!r.cancel(2), "the other tab's send goes on");
        assert!(r.finish_partial(slow, || ()) && r.is_current(slow));
        assert!(r.finish_with(slow, || ()));
        let (a, b) = (r.begin(1), r.begin(2));
        r.cancel_all();
        assert!(!r.is_busy() && !r.is_current(a) && !r.is_current(b));
        assert!(
            r.begin(1) > b + 1,
            "a late response is not taken for a new one"
        );
    }
}
