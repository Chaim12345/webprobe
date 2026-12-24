//! The active scan checks, above webprobe-engine so that a change here does
//! not compile the engine again. A program that scans registers them at
//! start-up: [`register`].

// The names the moved files know the engine by.
#[cfg(test)]
use webprobe_engine::{ai, api_defs, crawl_login, ext_calls, project, scan_library};
use webprobe_engine::{
    audit_plan, crawl, ext_host, host_probe_state, net, resource_pool, scan_config, subdomains,
    tasks,
};
mod scan {
    #[cfg(test)]
    pub use crate::checks;
    pub use webprobe_engine::scan::*;
    #[cfg(test)]
    pub use webprobe_passive_checks::passive_checks;
}

pub mod checks;
pub use checks::register;
