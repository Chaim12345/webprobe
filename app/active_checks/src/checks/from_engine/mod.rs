// Engine tests that run real checks. The engine cannot depend on the crate
// that holds them, so they are built here.

#[cfg(feature = "agent")]
mod agent_artex_tests;
#[cfg(feature = "agent")]
mod agent_loop_tests;
mod live_active_tests;
mod net_intercept_all_tests;
mod net_shared_diagnostic_tests;
mod scan_audit_ranges_tests;
mod scan_bcheck_checks_tests;
mod scan_insertion_tests;
mod scan_library_tests;
mod tasks_tests;
