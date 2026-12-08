//! Scanner switches and settings that are not part of the scan configuration: live audit, speed, accuracy, extra checks and the passive location cap.
//! Owned as one value of `Shared` (the pattern of `ProxyHistory` and
//! `ScanRun`).

use super::*;

pub struct ScanSettings {
    pub enabled: AtomicBool,
    /// Burp scan configuration "Audit speed" (burp.Zsv7): 0 fast, 1 normal, 2 thorough.
    pub speed: AtomicU8,
    /// Which checks run and which insertion point types are attacked.
    // The scan configuration lives in tool_state (scan_config::shared_config).
    /// Burp scan configuration "Audit accuracy" (burp.Zgnf): 0 minimise false
    /// negatives, 1 normal, 2 minimise false positives.
    pub accuracy: AtomicU8,
    /// Report WebProbe-only passive checks (names Burp's KB does not have).
    pub extra_checks: AtomicBool,
    /// unique locations already passively audited (CrawlDefaults.json max 1500)
    pub locations: Mutex<std::collections::BTreeSet<String>>,
    /// How many insertion points an active audit works on at once (Burp's
    /// resource pool "Maximum concurrent requests", default 10). 1 audits
    /// them strictly one after another.
    pub concurrency: AtomicUsize,
}

/// Burp's default resource pool: 10 concurrent requests.
pub const DEFAULT_SCAN_CONCURRENCY: usize = 10;
/// Upper bound of the setting (Burp's field takes up to 999).
pub const MAX_SCAN_CONCURRENCY: usize = 999;

impl ScanSettings {
    /// The concurrency in force, always within 1..=[`MAX_SCAN_CONCURRENCY`].
    pub fn concurrency(&self) -> usize {
        self.concurrency
            .load(Ordering::SeqCst)
            .clamp(1, MAX_SCAN_CONCURRENCY)
    }
}

impl Default for ScanSettings {
    fn default() -> Self {
        ScanSettings {
            enabled: AtomicBool::new(true),
            speed: AtomicU8::new(1),
            accuracy: AtomicU8::new(1),
            extra_checks: AtomicBool::new(false),
            locations: Mutex::new(std::collections::BTreeSet::new()),
            concurrency: AtomicUsize::new(DEFAULT_SCAN_CONCURRENCY),
        }
    }
}
