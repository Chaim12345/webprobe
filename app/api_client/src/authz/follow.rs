//! NX-6: replay each new in-scope proxied request as it arrives, on a worker
//! thread with a bounded queue. Off until switched on, with a pause of its
//! own. The replays are never listed in HTTP history, so they are never
//! replayed again.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use webprobe_support::util;

use super::live_filter::LiveFilter;
use super::{AuthzError, Job, RunOptions, Summary, everything, keep, slot, url_of};
use crate::net::Shared;

/// Requests waiting to be replayed at most; newer ones are counted and
/// left out while it is full.
pub const QUEUE_MAX: usize = 200;

/// What following is doing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub enabled: bool,
    pub paused: bool,
    pub include_state_changing: bool,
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
        queued: follow.queue.len(),
        dropped: follow.dropped,
        filtered: follow.filtered,
    }
}

/// Stop or go on replaying; what arrives meanwhile waits in the queue.
pub fn set_paused(shared: &Shared, paused: bool) {
    slot(shared).follow.lock().paused = paused;
}

pub fn set_include_state_changing(shared: &Shared, on: bool) {
    slot(shared).follow.lock().include_state_changing = on;
}

/// Note where the history ends, so that only what comes after is taken.
/// False when nothing changes.
fn arm(shared: &Shared, on: bool) -> Option<u64> {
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
    if on {
        follow.cursor = Default::default();
        let _ = shared.history.read_new(&mut follow.cursor, |_| None::<()>);
        follow.seen_id = shared.history.max_id();
    }
    Some(follow.generation)
}

/// Switch following on or off.
pub fn set_enabled(shared: &Arc<Shared>, on: bool) -> Result<(), AuthzError> {
    let Some(generation) = arm(shared, on) else {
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
        arm(shared, false);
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
        if !shared.scope.lock().in_scope(&url_of(&e)) {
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

/// Replay the oldest waiting request. `None` when there is nothing to do.
fn replay_next(shared: &Arc<Shared>) -> Option<Summary> {
    let state = slot(shared);
    let epoch = state.epoch.load(Ordering::SeqCst);
    let (entry, options, generation) = {
        let mut follow = state.follow.lock();
        if !follow.enabled || follow.paused {
            return None;
        }
        let options = RunOptions {
            include_state_changing: follow.include_state_changing,
            max_requests: 0,
        };
        (follow.queue.pop_front()?, options, follow.generation)
    };
    let stop = || held_or_ended(shared, generation);
    let mut job = match Job::new(shared, options, &everything, &stop) {
        Ok(job) => job,
        Err(e) => {
            state.follow.lock().paused = true;
            webprobe_support::notice::toast(
                webprobe_support::notice::Level::Warn,
                format!("Authorization paused: {e}"),
            );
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
        assert!(arm(shared, true).is_some());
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
        arm(&shared, false);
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
        let first = arm(&shared, true).unwrap();
        assert!(!held_or_ended(&shared, first), "goes on when not paused");
        set_paused(&shared, true);
        let answer = asked(&shared, first);
        assert!(answer.recv_timeout(Duration::from_millis(300)).is_err());
        set_paused(&shared, false);
        assert_eq!(answer.recv_timeout(long), Ok(false), "Resume goes on");
        set_paused(&shared, true);
        let answer = asked(&shared, first);
        arm(&shared, false);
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
}
