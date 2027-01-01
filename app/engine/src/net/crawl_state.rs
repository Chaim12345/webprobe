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
    /// Likewise, the POST forms of pages.
    pub forms: Mutex<FoundForms>,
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
    /// #1324 C/D: the live crawl's own Task progress counters and Task log.
    pub progress: Mutex<CrawlProgress>,
}

/// #1324 C/D: Burp's live passive crawl "Task progress" (Site map items
/// added, Responses processed, Responses queued) and its "Task log" lines
/// ("> Adding response URL to site map"; live Burp 2026.7.3, 2026-12-09:
/// three responses to one URL are 3 processed, 1 item added).
#[derive(Default)]
pub struct CrawlProgress {
    /// Responses the crawl processed.
    pub processed: u64,
    /// Site map items the crawl added: responses at a URL it had not added.
    pub added: u64,
    /// The URLs added (bounded by [`CRAWL_SEEN_MAX`]; past it a URL is not
    /// remembered and so not counted again).
    seen: std::collections::HashSet<String>,
    /// The task's log, oldest first, bounded by [`CRAWL_LOG_MAX`].
    pub log: std::collections::VecDeque<String>,
    /// #1324 D: history ids of responses that arrived while task execution
    /// was paused ("Responses queued"), processed in order on Resume;
    /// bounded by [`CRAWL_CAPTURED_MAX`], the oldest drops first.
    pub queued: std::collections::VecDeque<u64>,
}

/// #1324: how many added URLs the crawl remembers.
pub const CRAWL_SEEN_MAX: usize = 100_000;
/// #1324: how many Task log lines the crawl keeps.
pub const CRAWL_LOG_MAX: usize = 1_000;

impl CrawlProgress {
    /// Hold a response for when task execution resumes.
    pub fn queue(&mut self, id: u64) {
        if self.queued.len() >= CRAWL_CAPTURED_MAX {
            self.queued.pop_front();
        }
        self.queued.push_back(id);
    }

    /// Count a processed response at `url`; a URL not added before is a
    /// new site map item and gets Burp's log line.
    pub fn note_response(&mut self, url: &str) {
        self.processed += 1;
        if self.seen.contains(url) || self.seen.len() >= CRAWL_SEEN_MAX {
            return;
        }
        self.seen.insert(url.to_string());
        self.added += 1;
        if self.log.len() >= CRAWL_LOG_MAX {
            self.log.pop_front();
        }
        self.log
            .push_back(format!("> Adding response {url} to site map"));
    }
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
        // #1479: the responses queued while paused are history ids too; a
        // Resume must not read them against rows that now hold those ids.
        self.progress.lock().queued.clear();
        self.captured_seq.fetch_add(1, Ordering::SeqCst);
    }

    /// #1479: another project's history replaced this one's. Its captured
    /// ids, queue, counters, added URLs and task log all go: none of them
    /// is the new project's.
    pub fn reset_for_project(&self) {
        self.captured.lock().clear();
        *self.progress.lock() = CrawlProgress::default();
        self.captured_seq.fetch_add(1, Ordering::SeqCst);
    }
}

impl Default for CrawlState {
    fn default() -> Self {
        CrawlState {
            capture: AtomicBool::new(true),
            links: Mutex::new(std::collections::BTreeSet::new()),
            forms: Default::default(),
            items: Default::default(),
            captured: Default::default(),
            captured_seq: AtomicU64::new(0),
            progress: Default::default(),
        }
    }
}

#[cfg(test)]
mod progress_tests {
    use super::*;

    #[test]
    fn responses_to_one_url_add_one_site_map_item() {
        // Burp 2026.7.3: three responses to one URL, 3 processed, 1 added.
        let mut p = CrawlProgress::default();
        for _ in 0..3 {
            p.note_response("http://127.0.0.1:18766/rand");
        }
        p.note_response("http://127.0.0.1:18766/other");
        assert_eq!((p.processed, p.added), (4, 2));
        assert_eq!(
            p.log.iter().cloned().collect::<Vec<_>>(),
            [
                "> Adding response http://127.0.0.1:18766/rand to site map",
                "> Adding response http://127.0.0.1:18766/other to site map"
            ]
        );
    }
}
