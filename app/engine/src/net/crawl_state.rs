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
}

/// #1329: how many processed responses the live crawl remembers for its
/// "Items added to site map" panel.
pub const CRAWL_CAPTURED_MAX: usize = 10_000;

impl Default for CrawlState {
    fn default() -> Self {
        CrawlState {
            capture: AtomicBool::new(true),
            links: Mutex::new(std::collections::BTreeSet::new()),
            items: Default::default(),
            captured: Default::default(),
        }
    }
}
