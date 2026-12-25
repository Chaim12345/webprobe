//! The agentic task engine (F-22, Route A) and the tool catalog, above every
//! other part of the engine so that a change here does not compile those
//! again. `webprobe-engine` re-exports it with its `agent` feature.

// The names the files know the engine by.
use webprobe_api_client::{api_client, api_workbench, authz, collection_security, graphql};
use webprobe_engine_base::{
    ai, body_convert, burp_config, crawl_live, crawled_pages, cve_list, discovery, ext_ai,
    ext_calls, fast_send, forbidden_bypass, fuzz, iis_short_names, intruder_run, js_recon,
    jwt_editor, jwt_keys, log_expr, logger_export, net, param_discovery, param_issues, port_scan,
    recon, render_page, scan, scan_config, search, sensitive, subdomains, target_analysis, tasks,
    tech_detect, tool_settings, vhost_discovery, viewstate,
};

#[cfg(test)]
use webprobe_engine_base::signing;

// The modules whose tests need the tools: those tests are here, under the
// names they had.
#[cfg(not(test))]
use webprobe_engine_base::{conversion_tags, ext_host};
#[cfg(not(test))]
use webprobe_project::burp_project;
use webprobe_project::project;
#[cfg(test)]
mod burp_project {
    pub use webprobe_project::burp_project::*;
    mod tests;
}
#[cfg(test)]
mod conversion_tags {
    pub use webprobe_engine_base::conversion_tags::*;
    mod tests;
}
#[cfg(test)]
mod ext_host {
    pub use webprobe_engine_base::ext_host::*;
    mod tests;
}

pub mod agent;
