//! The queue in front of an extension's handlers (#1847).
//!
//! The bridge runs the messages of one lane one after another. They wait here
//! rather than there, first come first served, so that WebProbe knows which
//! message a handler has and since when: a message that waits for the ones
//! before it is late, and that says nothing about the handler. The bridge is
//! given only a few ahead of the one it runs, so a lane never waits for the
//! next message to cross the pipe and the JVM does not hold the rest.
//!
//! No bridge message says when a handler starts. It starts when the message
//! before it is answered, and the answers pass through here. An answer counts
//! also when its caller has long gone on without it: until then the handler
//! still has the lane.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::thread::{Thread, ThreadId};
use std::time::{Duration, Instant};

use webprobe_support::sync::Mutex;

/// Messages of a lane that are handled at the same time.
const WIDTH: usize = 1;
/// Messages the bridge has beside those, so eight callers never wait here.
const AHEAD: usize = 8;
/// How often a waiting caller looks whether it is still to wait.
pub const LOOK: Duration = Duration::from_millis(250);

/// A message the bridge has and has not answered.
struct Sent {
    id: u64,
    /// When its handler could start; None while others are before it.
    started: Option<Instant>,
    /// Calls of the handler that WebProbe has not answered, since when there
    /// is one, and the time spent on earlier ones. None of it counts.
    calls: usize,
    calling: Option<Instant>,
    excused: Duration,
    /// The caller went on without the answer.
    left: bool,
}

impl Sent {
    fn new(id: u64) -> Self {
        Sent {
            id,
            started: None,
            calls: 0,
            calling: None,
            excused: Duration::ZERO,
            left: false,
        }
    }

    /// How long the handler has had the message, without the time it spent
    /// waiting for WebProbe.
    fn running(&self) -> Option<Duration> {
        // One reading of the clock: with two, what passes between them would
        // count as the handler's.
        let now = Instant::now();
        let calling = (self.calling).map_or(Duration::ZERO, |t| now.duration_since(t));
        let had = now.duration_since(self.started?);
        Some(had.saturating_sub(self.excused + calling))
    }
}

struct Waiting {
    id: u64,
    thread: Thread,
}

#[derive(Default)]
struct Lane {
    /// Messages let through: those in `sent`, and those about to be.
    through: usize,
    /// In the order they were written, which is the order they are handled in.
    sent: VecDeque<Sent>,
    waiting: VecDeque<Waiting>,
    /// The wait was reported; until nobody waits any more.
    reported: bool,
}

impl Lane {
    /// After a change: start what can start, let through what may go.
    fn advance(&mut self) {
        for sent in self.sent.iter_mut().take(WIDTH) {
            sent.started.get_or_insert_with(Instant::now);
        }
        while self.through < WIDTH + AHEAD
            && let Some(next) = self.waiting.pop_front()
        {
            self.through += 1;
            next.thread.unpark();
        }
        if self.waiting.is_empty() && self.through <= WIDTH {
            self.reported = false;
        }
    }

    /// The longest a handler of this lane has had its message.
    fn longest(&self) -> Duration {
        let running = self.sent.iter().filter_map(Sent::running);
        running.max().unwrap_or_default()
    }
}

#[derive(Default)]
struct State {
    lanes: HashMap<usize, Lane>,
    /// The lane of each message the bridge has.
    lane_of: HashMap<u64, usize>,
    /// Threads that answer a call of a handler, and the message it has.
    serving: HashMap<ThreadId, u64>,
    closed: bool,
}

impl State {
    fn sent_mut(&mut self, id: u64) -> Option<&mut Sent> {
        let lane = self.lane_of.get(&id)?;
        let sent = &mut self.lanes.get_mut(lane)?.sent;
        sent.iter_mut().find(|s| s.id == id)
    }
}

/// Why a message was not let through.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// The bridge has stopped.
    Closed,
    /// The caller does not want it handled any more.
    GaveUp,
    /// It has waited its time behind a handler that does not return.
    Stuck,
    /// It comes from a call of the very handler that has the lane, which
    /// waits for that call: it would wait for itself.
    OwnCall,
}

/// How far a message is.
#[derive(Debug, PartialEq, Eq)]
pub enum Progress {
    /// Behind others.
    Queued,
    /// A handler has had it for so long.
    Running(Duration),
    /// Answered.
    Answered,
}

/// The lanes of one extension.
#[derive(Clone, Default)]
pub struct Lanes(Arc<Mutex<State>>);

impl Lanes {
    /// Wait for a place in `lane`. While it waits `gave_up` is asked now and
    /// then. After it, either `sent` or `not_sent` follows.
    pub fn enter(
        &self,
        lane: usize,
        id: u64,
        patience: Duration,
        gave_up: &dyn Fn() -> bool,
        waited: &dyn Fn(Instant),
    ) -> Result<(), Refused> {
        let since = Instant::now();
        {
            let mut s = self.0.lock();
            if s.closed {
                return Err(Refused::Closed);
            }
            if let Some(on) = s.serving.get(&std::thread::current().id())
                && s.lane_of.get(on) == Some(&lane)
            {
                return Err(Refused::OwnCall);
            }
            let l = s.lanes.entry(lane).or_default();
            if l.waiting.is_empty() && l.through < WIDTH + AHEAD {
                l.through += 1;
                return Ok(());
            }
            let thread = std::thread::current();
            l.waiting.push_back(Waiting { id, thread });
        }
        loop {
            std::thread::park_timeout(LOOK);
            // Asked without the lock: both may take locks of their own.
            let given_up = gave_up();
            waited(since);
            let mut s = self.0.lock();
            let closed = s.closed;
            let l = s.lanes.entry(lane).or_default();
            let Some(at) = l.waiting.iter().position(|w| w.id == id) else {
                // Let through, also when the bridge stopped just then: the
                // write says so.
                return Ok(());
            };
            let refused = if closed {
                Refused::Closed
            } else if given_up {
                Refused::GaveUp
            } else if l.longest() >= patience {
                Refused::Stuck
            } else {
                continue;
            };
            l.waiting.remove(at);
            l.advance();
            return Err(refused);
        }
    }

    /// The message is being written. To be called in the order of writing.
    pub fn sent(&self, lane: usize, id: u64) {
        let mut s = self.0.lock();
        s.lane_of.insert(id, lane);
        let l = s.lanes.entry(lane).or_default();
        l.sent.push_back(Sent::new(id));
        l.advance();
    }

    /// The message was let through and could not be written.
    pub fn not_sent(&self, lane: usize, id: u64) {
        if self.answered(id).is_none() {
            let mut s = self.0.lock();
            let l = s.lanes.entry(lane).or_default();
            l.through = l.through.saturating_sub(1);
            l.advance();
        }
    }

    /// The bridge answered `id`: the next one starts. None for a message that
    /// is not from here, else whether its caller had gone on without it.
    pub fn answered(&self, id: u64) -> Option<bool> {
        let mut s = self.0.lock();
        let lane = s.lane_of.remove(&id)?;
        let l = s.lanes.get_mut(&lane)?;
        let at = l.sent.iter().position(|m| m.id == id)?;
        let left = l.sent.remove(at)?.left;
        l.through = l.through.saturating_sub(1);
        l.advance();
        Some(left)
    }

    /// The caller of `id` goes on without the answer.
    pub fn leave(&self, id: u64) {
        if let Some(sent) = self.0.lock().sent_mut(id) {
            sent.left = true;
        }
    }

    pub fn progress(&self, id: u64) -> Progress {
        let mut s = self.0.lock();
        match s.sent_mut(id) {
            None => Progress::Answered,
            Some(sent) => sent.running().map_or(Progress::Queued, Progress::Running),
        }
    }

    /// Count the time of `id` from now: its handler has shown that it works.
    pub fn restart(&self, id: u64) {
        if let Some(sent) = self.0.lock().sent_mut(id) {
            sent.excused = Duration::ZERO;
            sent.started = sent.started.map(|_| Instant::now());
        }
    }

    /// The longest a handler of `lane` has had its message.
    pub fn longest(&self, lane: usize) -> Duration {
        let s = self.0.lock();
        s.lanes.get(&lane).map(Lane::longest).unwrap_or_default()
    }

    /// How many messages wait in `lane`, for the one line that says so while
    /// there are any; None when it was said.
    pub fn report(&self, lane: usize) -> Option<usize> {
        let mut s = self.0.lock();
        let l = s.lanes.get_mut(&lane)?;
        let n = (l.waiting.len() + l.through).saturating_sub(WIDTH);
        (n > 0 && !std::mem::replace(&mut l.reported, true)).then_some(n)
    }

    /// The handler that has `id` called WebProbe. Until the answer, when the
    /// returned value goes, its time does not count.
    pub fn called(&self, id: u64) -> Option<Caller> {
        let mut s = self.0.lock();
        let sent = s.sent_mut(id)?;
        sent.calls += 1;
        sent.calling.get_or_insert_with(Instant::now);
        Some(Caller {
            lanes: self.clone(),
            id,
            thread: None,
        })
    }

    /// How many messages of `lane` have been let through and not answered.
    #[cfg(test)]
    pub fn in_bridge(&self, lane: usize) -> usize {
        self.0.lock().lanes.get(&lane).map_or(0, |l| l.through)
    }

    /// The bridge has stopped: nobody waits any more.
    pub fn close(&self) {
        let mut s = self.0.lock();
        s.closed = true;
        for waiting in s.lanes.values().flat_map(|l| &l.waiting) {
            waiting.thread.unpark();
        }
    }
}

/// A call of a handler that WebProbe is answering.
pub struct Caller {
    lanes: Lanes,
    id: u64,
    /// The thread that does its work.
    thread: Option<ThreadId>,
}

impl Caller {
    /// This thread does the work of the call, so a message for the handler's
    /// lane that comes from it must not wait there.
    pub fn here(mut self) -> Self {
        let thread = std::thread::current().id();
        self.lanes.0.lock().serving.insert(thread, self.id);
        self.thread = Some(thread);
        self
    }
}

impl Drop for Caller {
    fn drop(&mut self) {
        let mut s = self.lanes.0.lock();
        if let Some(thread) = &self.thread {
            s.serving.remove(thread);
        }
        if let Some(sent) = s.sent_mut(self.id) {
            sent.calls = sent.calls.saturating_sub(1);
            if sent.calls == 0
                && let Some(since) = sent.calling.take()
            {
                sent.excused += since.elapsed();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    const LONG: Duration = Duration::from_secs(20);

    fn never() -> bool {
        false
    }

    /// Let `id` through and write it.
    fn send(lanes: &Lanes, lane: usize, id: u64) {
        lanes.enter(lane, id, LONG, &never, &|_| {}).unwrap();
        lanes.sent(lane, id);
    }

    fn running(lanes: &Lanes, id: u64) -> Duration {
        match lanes.progress(id) {
            Progress::Running(d) => d,
            other => panic!("{id} is {other:?}"),
        }
    }

    #[test]
    fn a_message_runs_from_when_the_one_before_it_is_answered() {
        let lanes = Lanes::default();
        send(&lanes, 1, 10);
        send(&lanes, 1, 11);
        send(&lanes, 2, 12);
        std::thread::sleep(Duration::from_millis(60));
        assert!(running(&lanes, 10) >= Duration::from_millis(60));
        assert_eq!(lanes.progress(11), Progress::Queued);
        assert!(running(&lanes, 12) >= Duration::from_millis(60));
        // Its caller leaving does not free the lane, its answer does.
        lanes.leave(10);
        assert_eq!(lanes.progress(11), Progress::Queued);
        let before = Instant::now();
        assert_eq!(lanes.answered(10), Some(true));
        assert!(running(&lanes, 11) <= before.elapsed());
        assert_eq!(lanes.answered(11), Some(false));
        assert_eq!(lanes.progress(11), Progress::Answered);
        assert_eq!(lanes.answered(99), None, "not from here");
    }

    #[test]
    fn the_bridge_gets_a_few_ahead_and_the_rest_in_order() {
        let lanes = Lanes::default();
        for id in 0..(WIDTH + AHEAD) as u64 {
            send(&lanes, 1, id);
        }
        let (tx, rx) = mpsc::channel();
        for id in 100..105u64 {
            let (theirs, done) = (lanes.clone(), tx.clone());
            std::thread::spawn(move || {
                send(&theirs, 1, id);
                done.send(id).unwrap();
            });
            // In line before the next one comes.
            let until = Instant::now() + LONG;
            while lanes.0.lock().lanes[&1].waiting.len() as u64 != id - 99 {
                assert!(Instant::now() < until);
                std::thread::yield_now();
            }
        }
        assert!(rx.try_recv().is_err(), "there is no place yet");
        for (answered, next) in (0..5u64).zip(100..) {
            lanes.answered(answered).unwrap();
            assert_eq!(rx.recv_timeout(LONG), Ok(next));
        }
    }

    #[test]
    fn time_a_handler_waits_for_webprobe_does_not_count() {
        let lanes = Lanes::default();
        let nap = Duration::from_millis(120);
        let begin = Instant::now();
        send(&lanes, 1, 10);
        let (one, two) = (lanes.called(10).unwrap(), lanes.called(10).unwrap());
        let own = begin.elapsed();
        std::thread::sleep(nap);
        drop(one);
        std::thread::sleep(nap);
        assert!(running(&lanes, 10) <= own, "two calls overlap: none counts");
        let answered = Instant::now();
        drop(two);
        assert!(running(&lanes, 10) <= own + answered.elapsed());
        std::thread::sleep(nap);
        assert!(running(&lanes, 10) >= nap, "and then it counts again");
        assert!(lanes.called(99).is_none());
        let again = Instant::now();
        lanes.restart(10);
        assert!(running(&lanes, 10) <= again.elapsed());
    }

    /// A handler that sends a request which its own handlers would see.
    #[test]
    fn a_message_from_a_handlers_own_call_does_not_wait_for_that_handler() {
        let lanes = Lanes::default();
        send(&lanes, 1, 10);
        let call = lanes.called(10).unwrap().here();
        let enter = |lane, id| lanes.enter(lane, id, LONG, &never, &|_| {});
        assert_eq!(enter(1, 11), Err(Refused::OwnCall));
        assert_eq!(enter(2, 12), Ok(()), "another lane is free");
        drop(call);
        assert_eq!(enter(1, 13), Ok(()));
    }

    #[test]
    fn a_waiting_message_leaves_when_told_to_or_when_the_lane_is_stuck() {
        let lanes = Lanes::default();
        for id in 0..(WIDTH + AHEAD) as u64 {
            send(&lanes, 1, id);
        }
        let brief = Duration::from_millis(50);
        assert_eq!(
            lanes.enter(1, 50, LONG, &|| true, &|_| {}),
            Err(Refused::GaveUp)
        );
        assert_eq!(
            lanes.enter(1, 51, brief, &never, &|_| {}),
            Err(Refused::Stuck)
        );
        assert!(lanes.longest(1) >= brief);
        // One with more patience gets its turn when the lane moves again.
        let waiting = {
            let lanes = lanes.clone();
            std::thread::spawn(move || lanes.enter(1, 52, LONG, &never, &|_| {}))
        };
        for id in 0..WIDTH as u64 {
            lanes.answered(id);
        }
        assert_eq!(waiting.join().unwrap(), Ok(()));
        let closing = {
            let lanes = lanes.clone();
            std::thread::spawn(move || lanes.enter(1, 53, LONG, &never, &|_| {}))
        };
        std::thread::sleep(brief);
        lanes.close();
        assert_eq!(closing.join().unwrap(), Err(Refused::Closed));
    }

    #[test]
    fn a_wait_is_reported_once_until_it_is_over() {
        let lanes = Lanes::default();
        assert_eq!(lanes.report(1), None);
        for id in 0..3 {
            send(&lanes, 1, id);
        }
        assert_eq!(lanes.report(1), Some(2));
        assert_eq!(lanes.report(1), None);
        lanes.answered(0);
        assert_eq!(lanes.report(1), None, "one still waits");
        lanes.answered(1);
        send(&lanes, 1, 3);
        assert_eq!(lanes.report(1), Some(1), "a new wait");
    }

    #[test]
    fn a_message_that_was_not_written_gives_its_place_back() {
        let lanes = Lanes::default();
        for id in 0..40 {
            lanes.enter(1, id, LONG, &never, &|_| {}).unwrap();
            if id % 2 == 0 {
                lanes.sent(1, id);
            }
            lanes.not_sent(1, id);
        }
        assert_eq!(lanes.0.lock().lanes[&1].through, 0);
    }
}
