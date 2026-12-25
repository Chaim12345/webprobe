// The checks a scan runs. The engine drives the scan; the active and passive
// check crates sit above it and hand their tables in at start-up
// (webprobe_active_checks::register, webprobe_passive_checks::register), the
// way scan/hooks.rs hands the scanner to net.

use std::any::Any;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use webprobe_support::diagnostics::Level;

use super::*;

/// The active checks and the stages that run them.
pub struct ActiveChecks {
    pub point: &'static [&'static dyn PointCheck],
    pub stored: &'static [&'static dyn StoredCheck],
    pub request: &'static [&'static dyn RequestCheck],
    /// The out-of-band slots the checks of each insertion point will use.
    pub slots_for: fn(&[InsertionPoint], &crate::scan_config::ScanConfig, ScanSpeed) -> Vec<String>,
    /// The slots of the request-level extra checks, after the others.
    pub extra_slots: fn(&[u8], &crate::scan_config::ScanConfig) -> Vec<String>,
    pub run_stored_seeding: fn(&ScanCtx, &[InsertionPoint]),
    pub run_point_checks: fn(&ScanCtx, &[InsertionPoint]) -> bool,
    pub run_point_checks_counted: fn(&ScanCtx, &[InsertionPoint], &(dyn Fn() + Sync)) -> bool,
    pub run_request_checks: fn(&ScanCtx),
    pub run_extension_checks: fn(&ScanCtx, &[InsertionPoint]),
    pub with_beside_checks: fn(&ScanCtx, &mut dyn FnMut()),
    /// The guard of a batch: dropping it waits for the checks that run beside.
    pub defer_beside_checks: fn(&Arc<Shared>) -> Box<dyn Any>,
    pub sweep_retrievals: fn(&Arc<Shared>, u64),
    pub run_stored_stage: fn(&Arc<Shared>, u64),
    pub run_access_stage: fn(&Arc<Shared>, u64),
    pub run_dom_stored_stage: fn(&Arc<Shared>, u64),
}

/// One exchange audited: with which checks are on, the state kept across
/// responses and the time the script analysis may take.
pub type RunPassive = fn(
    &HistEntry,
    &dyn Fn(&str) -> bool,
    Option<&webprobe_scan_state::passive_state::PassiveState>,
    Duration,
) -> Vec<ScanIssue>;

/// The passive checks.
pub struct PassiveChecks {
    /// The fixed record of every check, in run order.
    pub library: fn() -> &'static [CheckDef],
    pub run_budgeted: RunPassive,
    /// Whether `id` is one of WebProbe's own checks whose work is not done
    /// at all without the extra checks: script mining, version lookup.
    pub is_extra_work: fn(&str) -> bool,
    /// What a check needs and lacks, for the Settings check list.
    pub check_note: fn(&str) -> Option<String>,
}

static ACTIVE: OnceLock<&'static ActiveChecks> = OnceLock::new();
static PASSIVE: OnceLock<&'static PassiveChecks> = OnceLock::new();

/// Register the active checks. Calling it twice is harmless.
pub fn register_active_checks(checks: &'static ActiveChecks) {
    let _ = ACTIVE.set(checks);
}

/// Register the passive checks. Calling it twice is harmless.
pub fn register_passive_checks(checks: &'static PassiveChecks) {
    let _ = PASSIVE.set(checks);
}

const NOT_REGISTERED: &str = "no scan checks are registered in this program: call \
     webprobe_active_checks::register and webprobe_passive_checks::register at start-up";

/// The registered active checks.
///
/// # Panics
/// With none registered: a list without them must never read as complete.
pub fn active_checks_registered() -> &'static ActiveChecks {
    ACTIVE.get().expect(NOT_REGISTERED)
}

/// The registered passive checks.
///
/// # Panics
/// With none registered: an audit without them must never report "no issues".
pub fn passive_checks_registered() -> &'static PassiveChecks {
    PASSIVE.get().expect(NOT_REGISTERED)
}

/// Whether both kinds of checks are registered.
pub fn checks_registered() -> bool {
    ACTIVE.get().is_some() && PASSIVE.get().is_some()
}

/// Every passive check's record, in run order.
pub fn check_library() -> &'static [CheckDef] {
    (passive_checks_registered().library)()
}

/// Whether an audit can start. With checks missing it records the failure
/// (an error in the log, the item and the run), so that an audit which ran
/// nothing never reads as one which found nothing.
pub fn audit_can_run(shared: &Shared) -> bool {
    if checks_registered() {
        return true;
    }
    let run = shared.scan.run();
    run.item_failed.store(true, Ordering::SeqCst);
    run.errors.fetch_add(1, Ordering::SeqCst);
    shared.event(Level::Error, "scan.no_checks", NOT_REGISTERED, &[]);
    false
}

/// Whether proxied exchanges can be audited. With checks missing the log says
/// so once, not for every exchange.
pub fn live_audit_can_run(shared: &Shared) -> bool {
    static SAID: std::sync::Once = std::sync::Once::new();
    if checks_registered() {
        return true;
    }
    SAID.call_once(|| shared.event(Level::Error, "scan.no_checks", NOT_REGISTERED, &[]));
    false
}
