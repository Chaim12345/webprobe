//! The project files: WebProbe's own (`project`, `project_files`) and Burp's
//! (`burp_project`), above the parts of the engine whose state they save, so
//! that a change here does not compile those again. `webprobe-engine`
//! re-exports the modules.

// The names the files know the engine by.
use webprobe_api_client::{api_client, authz};
use webprobe_engine_base::{
    authn, conversion_tags, ext_calls, intruder_run, keystore, log_expr, resource_pool,
    scan_config, signing, tool_settings, traffic_log,
};
#[cfg(not(test))]
use webprobe_engine_base::{burp_config, crawled_pages, jwt_keys, net, scan, sensitive, tasks};

// The modules whose tests open a project file: those tests are here, under
// the names they had.
#[cfg(test)]
mod burp_config {
    pub use webprobe_engine_base::burp_config::*;
    mod session_rules_tests;
    pub(crate) mod session_rules {
        pub use webprobe_engine_base::burp_config::session_rules::*;
        mod tests;
    }
}
#[cfg(test)]
mod crawled_pages {
    pub use webprobe_engine_base::crawled_pages::*;
    #[path = "measure_tests.rs"]
    mod measure;
}
#[cfg(test)]
mod jwt_keys {
    pub use webprobe_engine_base::jwt_keys::*;
    mod tests;
}
#[cfg(test)]
mod net {
    pub use webprobe_engine_base::net::*;
    mod h3_tests;
    mod log_store {
        pub use webprobe_engine_base::net::*;
        mod tests;
    }
    mod sign_rule_tests;
    mod tls_client {
        pub use webprobe_engine_base::net::*;
        mod tests;
    }
}
#[cfg(test)]
mod scan {
    pub use webprobe_engine_base::scan::*;
    mod manual_issue_tests;
}
#[cfg(test)]
mod search {
    pub use webprobe_engine_base::search::*;
    mod tests;
}
#[cfg(test)]
mod sensitive {
    pub use webprobe_engine_base::sensitive::*;
    mod tests;
}
#[cfg(test)]
mod tasks {
    pub use webprobe_engine_base::tasks::*;
    mod tests;
}

mod burp_origin;
pub mod burp_project;
pub mod project;
pub mod project_files;
