//! NX-6: replay each new in-scope proxied request as it arrives, on a worker
//! thread with a bounded queue. Off until switched on, with a pause of its
//! own. The replays are never listed in HTTP history, so they are never
//! replayed again.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use webprobe_support::util;

use super::live_filter::LiveFilter;
use super::{AuthzError, Job, RunOptions, Summary, keep, slot, url_of};
use crate::net::Shared;

/// Requests waiting to be replayed at most; newer ones are counted and
/// left out while it is full.
pub const QUEUE_MAX: usize = 200;

/// Which URLs may be replayed, beside the project's scope.
pub type Only = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// What following is doing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub enabled: bool,
    pub paused: bool,
    /// Whether live replay sends state-changing methods.
    pub include_state_changing: bool,
    /// Whether the user's own runs do too: not when an agent's call allowed
    /// it, which was for that call's origins.
    pub runs_include_state_changing: bool,
    pub queued: usize,
    pub dropped: usize,
    /// Requests the filter left out.
    pub filtered: usize,
}

pub fn status(shared: &Shared) -> Status {
    let state = slot(shared);
    let follow = state.follow.lock();
    Status {
        enabled: follow.enabled,
        paused: follow.paused,
        include_state_changing: follow.include_state_changing,
        runs_include_state_changing: follow.include_state_changing && !follow.include_within_only,
        queued: follow.queue.len(),
        dropped: follow.dropped,
        filtered: follow.filtered,
    }
}

/// Stop or go on replaying; what arrives meanwhile waits in the queue.
pub fn set_paused(shared: &Shared, paused: bool) {
    slot(shared).follow.lock().paused = paused;
}

/// The user's own switch: it holds for live replay and for their runs.
pub fn set_include_state_changing(shared: &Shared, on: bool) {
    let state = slot(shared);
    let mut follow = state.follow.lock();
    follow.include_state_changing = on;
    follow.include_within_only = false;
}

/// Following for the URLs `only` is true of, as an agent's call asks for it.
struct Within {
    only: Only,
    include_state_changing: bool,
}

/// Note where the history ends, so that only what comes after is taken.
/// False when nothing changes.
fn arm(shared: &Shared, on: bool, within: Option<Within>) -> Option<u64> {
    let state = slot(shared);
    let mut follow = state.follow.lock();
    if follow.enabled == on {
        return None;
    }
    follow.enabled = on;
    follow.paused = false;
    follow.generation += 1;
    follow.queue.clear();
    follow.dropped = 0;
    follow.filtered = 0;
    follow.sessions = Default::default();
    if follow.only.is_some() {
        // What that call allowed ends with it, whoever switches it off.
        follow.include_state_changing = false;
        follow.include_within_only = false;
    }
    if let Some(within) = &within {
        follow.include_state_changing = within.include_state_changing;
        follow.include_within_only = within.include_state_changing;
    }
    follow.only = within.map(|w| w.only);
    if on {
        follow.cursor = Default::default();
        let _ = shared.history.read_new(&mut follow.cursor, |_| None::<()>);
        follow.seen_id = shared.history.max_id();
    }
    Some(follow.generation)
}

/// Switch following on or off.
pub fn set_enabled(shared: &Arc<Shared>, on: bool) -> Result<(), AuthzError> {
    switch(shared, on, None)
}

/// Switch following on for the URLs `only` is true of, with or without the
/// state-changing methods. Neither outlasts it.
pub fn enable_within(
    shared: &Arc<Shared>,
    only: Only,
    include_state_changing: bool,
) -> Result<(), AuthzError> {
    let within = Within {
        only,
        include_state_changing,
    };
    switch(shared, true, Some(within))
}

fn switch(shared: &Arc<Shared>, on: bool, within: Option<Within>) -> Result<(), AuthzError> {
    let Some(generation) = arm(shared, on, within) else {
        return Ok(());
    };
    if !on {
        return Ok(());
    }
    let weak = Arc::downgrade(shared);
    let spawned = util::try_spawn_named("authz-follow", move || {
        while let Some(shared) = weak.upgrade() {
            if slot(&shared).follow.lock().generation != generation {
                return;
            }
            collect(&shared);
            if replay_next(&shared).is_none() {
                crate::tasks::wait_for_change(&shared, Duration::from_millis(200));
            }
        }
    });
    if let Err(e) = spawned {
        arm(shared, false, None);
        return Err(e.into());
    }
    Ok(())
}

/// Move the new in-scope proxied requests into the queue.
fn collect(shared: &Shared) {
    let state = slot(shared);
    let rule = state.section.lock().follow_if.clone();
    let mut follow = state.follow.lock();
    if !follow.enabled {
        return;
    }
    let pick = |floor: u64| {
        move |e: &webprobe_session::history::Row| {
            (e.source.is_proxy() && e.id > floor).then(|| e.entry())
        }
    };
    let fresh = match shared.history.read_new(&mut follow.cursor, pick(0)) {
        Some(rows) => rows,
        // Rows were removed or another history loaded: read on from the
        // newest id already seen.
        None => {
            let floor = follow.seen_id.min(shared.history.max_id());
            shared
                .history
                .read_new(&mut follow.cursor, pick(floor))
                .unwrap_or_default()
        }
    };
    if fresh.is_empty() {
        return;
    }
    // Only an edited project file can hold one that cannot be read. It takes
    // nothing: nobody asked for more.
    let filter = LiveFilter::parse(&rule).ok();
    for e in fresh {
        follow.seen_id = follow.seen_id.max(e.id);
        let url = url_of(&e);
        if !shared.scope.lock().in_scope(&url) || follow.only.as_ref().is_some_and(|f| !f(&url)) {
            continue;
        }
        if !filter.as_ref().is_some_and(|f| f.takes(&e)) {
            follow.filtered += 1;
            continue;
        }
        if follow.queue.len() >= QUEUE_MAX {
            follow.dropped += 1;
        } else {
            follow.queue.push_back((*e).clone());
        }
    }
}

/// Asked before each request of a replay. Switching off ends the replay
/// (true); a pause holds it here, and Resume goes on with the same item, so
/// that no row is left half tested and nothing is sent twice.
fn held_or_ended(shared: &Shared, generation: u64) -> bool {
    loop {
        {
            let state = slot(shared);
            let follow = state.follow.lock();
            if !follow.enabled || follow.generation != generation {
                return true;
            }
            if !follow.paused {
                return false;
            }
        }
        crate::tasks::wait_for_change(shared, Duration::from_millis(200));
    }
}

/// Wait until everything the proxy has seen so far is replayed, `limit` at
/// most. False when something is left; paused, that is known at once.
pub fn wait_idle(shared: &Shared, limit: Duration) -> bool {
    let end = Instant::now() + limit;
    loop {
        collect(shared);
        {
            let state = slot(shared);
            let follow = state.follow.lock();
            if follow.queue.is_empty() && follow.busy.is_none() {
                return true;
            }
            if follow.paused {
                return false;
            }
        }
        let now = Instant::now();
        if now >= end {
            return false;
        }
        crate::tasks::wait_for_change(shared, (end - now).min(Duration::from_millis(100)));
    }
}

/// Ends the mark of the item in work, however its replay ends.
struct Busy<'a>(&'a Shared, u64);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        let state = slot(self.0);
        let mut follow = state.follow.lock();
        if follow.busy == Some(self.1) {
            follow.busy = None;
        }
    }
}

/// Replay the oldest waiting request. `None` when there is nothing to do.
fn replay_next(shared: &Arc<Shared>) -> Option<Summary> {
    let state = slot(shared);
    let epoch = state.epoch.load(Ordering::SeqCst);
    let (entry, options, generation, only) = {
        let mut follow = state.follow.lock();
        if !follow.enabled || follow.paused {
            return None;
        }
        let options = RunOptions {
            include_state_changing: follow.include_state_changing,
            max_requests: 0,
        };
        let entry = follow.queue.pop_front()?;
        follow.busy = Some(follow.generation);
        (entry, options, follow.generation, follow.only.clone())
    };
    let _busy = Busy(shared, generation);
    let allowed = |url: &str| only.as_ref().is_none_or(|f| f(url));
    let stop = || held_or_ended(shared, generation);
    let mut job = match Job::new(shared, options, &allowed, &stop) {
        Ok(job) => job,
        Err(e) => {
            state.follow.lock().paused = true;
            let why = format!("Authorization paused: {e}");
            webprobe_support::notice::on_console(&why);
            webprobe_support::notice::toast(webprobe_support::notice::Level::Warn, why);
            return None;
        }
    };
    let kept = std::mem::take(&mut state.follow.lock().sessions);
    if kept.revision == job.sessions.revision {
        job.sessions = kept;
    }
    let row = job.test(&entry);
    {
        let mut follow = state.follow.lock();
        if follow.generation == generation {
            follow.sessions = std::mem::take(&mut job.sessions);
        }
    }
    let mut summary = Summary {
        sent: job.sent,
        ..Summary::default()
    };
    summary.rows.extend(keep(shared, epoch, row));
    Some(summary)
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::site_tests::{Site, proxied, shared_for};
    use super::super::{NONE_LABEL, Verdict, current};
    use super::*;

    /// Switch on without the thread, so the test drives the steps.
    pub(crate) fn armed(shared: &Shared) {
        assert!(arm(shared, true, None).is_some());
    }

    pub(crate) fn drain(shared: &Arc<Shared>) {
        collect(shared);
        while replay_next(shared).is_some() {}
    }

    #[test]
    fn following_is_off_until_switched_on_and_takes_only_what_comes_after() {
        let site = Site::start();
        let shared = shared_for(&site);
        assert_eq!(status(&shared), Status::default());
        proxied(&shared, &site, "GET", "/public", 1);
        drain(&shared);
        assert!(current(&shared).rows.is_empty(), "off by default");
        armed(&shared);
        drain(&shared);
        assert!(current(&shared).rows.is_empty(), "the old item is not new");
        proxied(&shared, &site, "GET", "/admin", 2);
        drain(&shared);
        let rows = current(&shared).rows.clone();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].history_id, 2);
        assert_eq!(rows[0].cells.last().unwrap().identity, NONE_LABEL);
        assert_eq!(rows[0].cells.last().unwrap().verdict, Verdict::Refused);
        drain(&shared);
        assert_eq!(
            current(&shared).rows.len(),
            1,
            "its own requests are not taken"
        );
        assert_eq!(shared.history.len(), 2, "replays are not in HTTP history");
    }

    #[test]
    fn a_paused_queue_holds_and_is_bounded() {
        let site = Site::start();
        let shared = shared_for(&site);
        armed(&shared);
        set_paused(&shared, true);
        for id in 1..=(QUEUE_MAX as u64 + 3) {
            proxied(&shared, &site, "GET", "/public", id);
        }
        drain(&shared);
        let now = status(&shared);
        assert_eq!((now.queued, now.dropped), (QUEUE_MAX, 3));
        assert!(site.seen().is_empty(), "nothing is sent while paused");
        arm(&shared, false, None);
        assert_eq!(status(&shared).queued, 0);
    }

    /// A pause in the middle of an item holds its next request.
    #[test]
    fn a_pause_holds_a_replay_until_resume_or_off() {
        let site = Site::start();
        let shared = shared_for(&site);
        let asked = |shared: &Arc<Shared>, generation: u64| {
            let shared = shared.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || tx.send(held_or_ended(&shared, generation)));
            rx
        };
        let long = Duration::from_secs(10);
        let first = arm(&shared, true, None).unwrap();
        assert!(!held_or_ended(&shared, first), "goes on when not paused");
        set_paused(&shared, true);
        let answer = asked(&shared, first);
        assert!(answer.recv_timeout(Duration::from_millis(300)).is_err());
        set_paused(&shared, false);
        assert_eq!(answer.recv_timeout(long), Ok(false), "Resume goes on");
        set_paused(&shared, true);
        let answer = asked(&shared, first);
        arm(&shared, false, None);
        assert_eq!(answer.recv_timeout(long), Ok(true), "off ends it");
    }

    #[test]
    fn an_out_of_scope_item_is_not_queued() {
        let site = Site::start();
        let shared = shared_for(&site);
        shared.scope.lock().retain(|_| false);
        armed(&shared);
        proxied(&shared, &site, "GET", "/public", 1);
        drain(&shared);
        assert!(current(&shared).rows.is_empty());
        assert!(site.seen().is_empty());
    }

    /// An agent's call names its targets: the scope is not enough.
    #[test]
    fn only_what_the_caller_named_is_followed() {
        let site = Site::start();
        let shared = shared_for(&site);
        let within = Within {
            only: Arc::new(|url: &str| url.ends_with("/me")),
            include_state_changing: true,
        };
        assert!(arm(&shared, true, Some(within)).is_some());
        let now = status(&shared);
        assert!(now.include_state_changing && !now.runs_include_state_changing);
        proxied(&shared, &site, "GET", "/public", 1);
        proxied(&shared, &site, "GET", "/me", 2);
        drain(&shared);
        let rows = current(&shared).rows.clone();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].history_id, 2);
        // Switched off, the next one who follows is not bound by it, and
        // does not send what only that call allowed.
        arm(&shared, false, None);
        armed(&shared);
        let now = status(&shared);
        assert!(!now.include_state_changing && !now.runs_include_state_changing);
        proxied(&shared, &site, "GET", "/public", 3);
        drain(&shared);
        assert_eq!(current(&shared).rows.len(), 2);
    }

    #[test]
    fn waiting_ends_when_all_is_replayed_and_at_once_when_paused() {
        let site = Site::start();
        let shared = shared_for(&site);
        let long = Duration::from_secs(20);
        assert!(wait_idle(&shared, long), "off");
        set_enabled(&shared, true).unwrap();
        for id in 1..=5 {
            proxied(&shared, &site, "GET", "/me", id);
        }
        assert!(wait_idle(&shared, long));
        assert_eq!(current(&shared).rows.len(), 5);
        set_paused(&shared, true);
        proxied(&shared, &site, "GET", "/me", 6);
        let asked = Instant::now();
        assert!(!wait_idle(&shared, long));
        assert!(asked.elapsed() < long / 2);
        set_enabled(&shared, false).unwrap();
        assert!(wait_idle(&shared, long), "what was waiting is dropped");
    }
}
