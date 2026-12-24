//! The active scan checks, above webprobe-engine so that a change here does
//! not compile the engine again. A program that scans registers them at
//! start-up: [`register`].

// The names the moved files know the engine by.
use webprobe_engine::{
    audit_plan, crawl, ext_host, host_probe_state, net, resource_pool, scan_config, subdomains,
    tasks,
};
#[cfg(test)]
use webprobe_engine::{api_defs, crawl_login, scan_library};
mod scan {
    #[cfg(test)]
    pub use crate::checks;
    #[cfg(test)]
    pub use webprobe_passive_checks::passive_checks;
    pub use webprobe_engine::scan::*;
}

pub mod checks;
pub use checks::register;
