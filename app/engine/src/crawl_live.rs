//! What the crawl browser is doing right now (#1665): the page it is on, the
//! crawl's counters and, when someone is watching, a picture of the page.
//!
//! The browser runs headless, so without this a tester sees nothing until
//! the crawl ends. The state lives in a tool-state slot; the Dashboard's
//! "Live view" tab and the `crawl_live_status` tool read it. It is not
//! saved with the project, and the diagnostics channel never carries it (a
//! URL is traffic).

use std::sync::Arc;
use std::time::{Duration, Instant};

use webprobe_support::sync::Mutex;

use crate::net::Shared;

/// How long after the last viewer asked the crawl keeps taking pictures.
/// A picture costs the browser a render and the crawl a round trip, so an
/// unwatched crawl takes none.
const WATCH_FOR: Duration = Duration::from_secs(5);

/// The crawl browser's state, as a viewer gets it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    /// A browser crawl is running.
    pub running: bool,
    /// The engine that drives it ("Chromium", "Obscura"). Only Chromium
    /// renders, so only it sends pictures.
    pub engine: &'static str,
    /// The page the browser loaded last.
    pub url: String,
    pub title: String,
    /// Pages loaded so far, pages waiting, and requests the browser made.
    pub pages: usize,
    pub queued: usize,
    pub requests: usize,
    /// What the browser did last on the page ("Loaded", "Clicked a
    /// control", "Submitted a form").
    pub action: &'static str,
    /// The newest picture of the page (JPEG), and a number that changes
    /// with every new one.
    pub frame: Option<Arc<Vec<u8>>>,
    pub frame_seq: u64,
    /// Seconds since the crawl started, and since the page changed.
    pub elapsed_secs: u64,
    pub page_age_secs: u64,
}

#[derive(Default)]
struct State {
    snap: Snapshot,
    /// Browser crawls running now: a scan's two passes run side by side.
    crawls: usize,
    started: Option<Instant>,
    page_at: Option<Instant>,
    watched_until: Option<Instant>,
}

#[derive(Clone, Default)]
struct Slot(Arc<Mutex<State>>);

fn slot(shared: &Shared) -> Slot {
    shared.tool_state.get_or_insert()
}

/// The current state.
pub fn snapshot(shared: &Shared) -> Snapshot {
    let slot = slot(shared);
    let state = slot.0.lock();
    let mut snap = state.snap.clone();
    let now = Instant::now();
    snap.elapsed_secs = state.started.map_or(0, |t| now.duration_since(t).as_secs());
    snap.page_age_secs = state.page_at.map_or(0, |t| now.duration_since(t).as_secs());
    snap
}

/// A viewer is looking: the crawl takes pictures for the next few seconds.
/// The Live view calls this on every frame it draws, the tool when it is
/// asked for a picture.
pub fn watch(shared: &Shared) {
    slot(shared).0.lock().watched_until = Some(Instant::now() + WATCH_FOR);
}

/// Whether the crawl should take a picture now.
pub fn watched(shared: &Shared) -> bool {
    slot(shared)
        .0
        .lock()
        .watched_until
        .is_some_and(|t| Instant::now() < t)
}

/// A browser crawl starts.
pub(crate) fn start(shared: &Shared, engine: &'static str) {
    let slot = slot(shared);
    let mut state = slot.0.lock();
    let watched_until = state.watched_until;
    let frame_seq = state.snap.frame_seq;
    state.crawls += 1;
    if state.crawls > 1 {
        return;
    }
    *state = State {
        crawls: 1,
        snap: Snapshot {
            running: true,
            engine,
            frame_seq,
            ..Default::default()
        },
        started: Some(Instant::now()),
        page_at: None,
        watched_until,
    };
}

/// The browser is on `url` after `action`.
pub(crate) fn page(
    shared: &Shared,
    url: &str,
    title: &str,
    action: &'static str,
    counts: (usize, usize, usize),
) {
    let slot = slot(shared);
    let mut state = slot.0.lock();
    state.snap.url = url.to_string();
    state.snap.title = title.to_string();
    state.snap.action = action;
    (state.snap.pages, state.snap.queued, state.snap.requests) = counts;
    state.page_at = Some(Instant::now());
}

/// A new picture of the page.
pub(crate) fn frame(shared: &Shared, jpeg: Vec<u8>) {
    let slot = slot(shared);
    let mut state = slot.0.lock();
    state.snap.frame = Some(Arc::new(jpeg));
    state.snap.frame_seq += 1;
}

/// The crawl ended. The last page and picture stay to look at.
pub(crate) fn finish(shared: &Shared) {
    let slot = slot(shared);
    let mut state = slot.0.lock();
    state.crawls = state.crawls.saturating_sub(1);
    state.snap.running = state.crawls > 0;
}

/// Ends the live state when the crawl returns, however it returns.
pub(crate) struct Running<'a>(pub &'a Shared);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        finish(self.0);
    }
}

/// For tests of the views that show the state.
#[doc(hidden)]
pub mod testing {
    /// A running crawl on `url` with `picture` as its newest frame.
    pub fn set(shared: &super::Shared, url: &str, picture: Vec<u8>) {
        super::start(shared, "Chromium");
        super::page(shared, url, "", "Loaded the page", (1, 0, 1));
        super::frame(shared, picture);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_crawl_reports_its_page_and_takes_pictures_only_while_watched() {
        let shared = Shared::in_memory();
        assert_eq!(snapshot(&shared), Snapshot::default());
        assert!(!watched(&shared), "nobody is looking");
        {
            let _running = Running(&shared);
            start(&shared, "Chromium");
            page(&shared, "http://t.example/a", "A", "Loaded", (1, 4, 9));
            let snap = snapshot(&shared);
            assert!(snap.running);
            assert_eq!(
                (snap.url.as_str(), snap.title.as_str()),
                ("http://t.example/a", "A")
            );
            assert_eq!((snap.pages, snap.queued, snap.requests), (1, 4, 9));
            assert_eq!(snap.frame, None);
            watch(&shared);
            assert!(watched(&shared));
            frame(&shared, vec![1, 2, 3]);
            let snap = snapshot(&shared);
            assert_eq!(snap.frame.as_deref(), Some(&vec![1, 2, 3]));
            assert_eq!(snap.frame_seq, 1);
        }
        // Ended: not running, the last page and picture are still there.
        let snap = snapshot(&shared);
        assert!(!snap.running);
        assert_eq!(snap.url, "http://t.example/a");
        assert!(snap.frame.is_some());
        // The next crawl starts clean but keeps counting pictures, so a
        // viewer that compares numbers sees the change.
        start(&shared, "Obscura");
        let snap = snapshot(&shared);
        assert!(snap.running && snap.url.is_empty() && snap.frame.is_none());
        assert_eq!(snap.engine, "Obscura");
        assert_eq!(snap.frame_seq, 1);
        assert!(watched(&shared), "a viewer stays a viewer across crawls");
    }
}
