//! Crawler and site map state of the proxy: the capture switch, discovered links and crawl-only items.
//! Owned as one value of `Shared` (the pattern of `ProxyHistory` and
//! `ScanRun`).

use super::*;

pub struct CrawlState {
    /// Dashboard task 1, "Live passive crawl from Proxy": while on, links in
    /// proxied responses are added to the site map as unrequested items.
    pub capture: AtomicBool,
    /// Unrequested site-map items found by the live passive crawl:
    /// (origin "scheme://host[:port]", path).
    pub links: Mutex<std::collections::BTreeSet<(String, String)>>,
    /// Items requested by the crawler (site map contents that are not proxy
    /// history, as in Burp).
    pub items: webprobe_session::history::ProxyHistory,
    /// #1329: history ids of the responses the live crawl processed (the
    /// rows of its "Items added to site map" panel), oldest first; bounded,
    /// the oldest drops first.
    pub captured: Mutex<std::collections::VecDeque<u64>>,
    /// #1329 r3: bumps on every captured-record change, so a UI cache keyed
    /// on it never goes stale after `captured`'s length saturates at
    /// [`CRAWL_CAPTURED_MAX`].
    pub captured_seq: AtomicU64,
}

/// #1329: how many processed responses the live crawl remembers for its
/// "Items added to site map" panel.
pub const CRAWL_CAPTURED_MAX: usize = 10_000;

impl CrawlState {
    /// #1329: record `id` as a response the live crawl processed. Gated on
    /// the capture switch: a response that arrived while capturing was off
    /// never shows as a crawl item.
    pub fn note_processed(&self, id: u64) {
        if !self.capture.load(Ordering::SeqCst) {
            return;
        }
        let mut captured = self.captured.lock();
        if captured.len() >= CRAWL_CAPTURED_MAX {
            captured.pop_front();
        }
        captured.push_back(id);
        drop(captured);
        self.captured_seq.fetch_add(1, Ordering::SeqCst);
    }

    /// #1329 r3: the record holds history ids, so it clears with the
    /// history (a cleared or replaced history reuses ids).
    pub fn clear_captured(&self) {
        self.captured.lock().clear();
        self.captured_seq.fetch_add(1, Ordering::SeqCst);
    }
}

impl Default for CrawlState {
    fn default() -> Self {
        CrawlState {
            capture: AtomicBool::new(true),
            links: Mutex::new(std::collections::BTreeSet::new()),
            items: Default::default(),
            captured: Default::default(),
            captured_seq: AtomicU64::new(0),
        }
    }
}
