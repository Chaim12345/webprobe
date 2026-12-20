//! Id counters for the numbered things (history rows, issues, crawl items, tasks).
//! Owned as one value of `Shared` (the pattern of `ProxyHistory` and
//! `ScanRun`).

use super::*;

pub struct IdCounters {
    pub next_id: AtomicU64,
    /// Scan issue numbers: their own sequence, so passive findings do not leave
    /// gaps in the HTTP history numbering (Burp numbers each list from 1).
    pub next_issue: AtomicU64,
    /// Crawler / site-map-only items: they are not Proxy history rows, so they
    /// number on their own. The Target site map keys rows by (kind, id).
    pub next_crawl: AtomicU64,
    pub next_task: AtomicU64,
}

impl Default for IdCounters {
    fn default() -> Self {
        IdCounters {
            next_id: AtomicU64::new(1),
            next_issue: AtomicU64::new(1),
            next_crawl: AtomicU64::new(1),
            next_task: AtomicU64::new(1),
        }
    }
}
