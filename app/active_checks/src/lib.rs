//! The active scan checks, above webprobe-engine so that a change here does
//! not compile the engine again. A program that scans registers them at
//! start-up: [`register`].

// The names the moved files know the engine by.
#[cfg(all(test, feature = "agent"))]
use webprobe_engine::ai;
#[cfg(not(test))]
use webprobe_engine::ext_host;
#[cfg(test)]
use webprobe_engine::{
    api_defs, crawl_login, ext_ai, ext_calls, intruder_run, project, scan_library,
};
use webprobe_engine::{
    audit_plan, crawl, host_probe_state, net, resource_pool, scan_config, subdomains, tasks,
};
/// The engine's extension host, with the tests of it that run real checks
/// (their names are the ones the JVM gate runs).
#[cfg(test)]
mod ext_host {
    mod tests;
    pub use webprobe_engine::ext_host::*;
}
mod scan {
    #[cfg(test)]
    pub use crate::checks;
    pub use webprobe_engine::scan::*;
    #[cfg(test)]
    pub use webprobe_passive_checks::passive_checks;
}

pub mod checks;
pub use checks::register;

/// Every check, registered as a program registers them: what a test that
/// runs a scan or an audit calls first.
#[cfg(test)]
pub(crate) fn test_checks() {
    register();
    webprobe_passive_checks::register();
}
