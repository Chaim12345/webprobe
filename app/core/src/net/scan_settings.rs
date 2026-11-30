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
}

impl Default for ScanSettings {
    fn default() -> Self {
        ScanSettings {
            enabled: AtomicBool::new(true),
            speed: AtomicU8::new(1),
            accuracy: AtomicU8::new(1),
            extra_checks: AtomicBool::new(false),
            locations: Mutex::new(std::collections::BTreeSet::new()),
        }
    }
}
