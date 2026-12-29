// What the check files take with `use super::*`: the scanner base, the names
// it uses, and each other.

pub use crate::net::{HistEntry, Shared};
pub use std::sync::Arc;
pub use std::sync::atomic::Ordering;
pub use webprobe_engine_base::scan::*;
pub use webprobe_support::util;

/// Content security policy issues (burp.Zxr9 / Zupz / Zifp).
pub mod csp;
/// NX-11: the script mining passive checks (WebProbe's own).
pub mod js_mining;
pub mod pack;
/// Passive checks, one registered unit each (R-04), and the metadata
/// catalogue derived from that registry.
pub mod passive_checks;
pub mod retirejs;
pub mod signed_cookies;

pub mod passive_library;
pub use passive_library::*;

pub mod known_cves;

#[cfg(test)]
mod passive_library_tests;

/// The table [`webprobe_engine_base::scan::register_passive_checks`] takes.
static CHECKS: PassiveChecks = PassiveChecks {
    library: passive_checks::check_library,
    run_budgeted: passive_checks::run_passive_budgeted,
    is_extra_work: |id| {
        js_mining::is_mining_check(id)
            || id == known_cves::CH_KNOWN_CVES.id
            || id == signed_cookies::CH_SIGNED_COOKIE.id
    },
    check_note: |id| retirejs::check_note(id).or_else(|| known_cves::check_note(id)),
};

/// Register the passive checks; call once at start-up, before the first
/// audit. Calling it twice is harmless.
pub fn register() {
    register_passive_checks(&CHECKS);
}
