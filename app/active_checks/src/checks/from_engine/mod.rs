// Engine tests that run real checks. The engine cannot depend on the crate
// that holds them, so they are built here.

#[cfg(feature = "agent")]
mod agent_artex;
#[cfg(feature = "agent")]
mod agent_loop;
mod ext_host;
mod live_active;
mod net_intercept_all_tests;
mod net_shared_diagnostic_tests;
mod scan_audit_ranges;
mod scan_bcheck_checks;
mod scan_insertion;
mod scan_library;
mod tasks;
