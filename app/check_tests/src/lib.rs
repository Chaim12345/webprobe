//! Tests of webprobe-core and webprobe-report that run real scan checks. They
//! are built above both and the check crates, so that a change in a check
//! does not compile core's or report's tests again. The crate holds nothing
//! else.

// The names the moved tests know core by.
#[cfg(test)]
use webprobe_core::{
    api_defs, codec, collaborator, cookie_jar, crawl, h2, h2_server, intercept_rules, intruder,
    jwt, macros, mime, net, project, scan, scan_config, site_graph, sync, util,
};

/// Every check, registered as a program registers them.
#[cfg(test)]
fn test_checks() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
}

#[cfg(test)]
mod agent_artex_tests;
#[cfg(test)]
mod agent_loop_tests;
#[cfg(test)]
mod api_definition_tests;
#[cfg(test)]
mod bcheck_library_tests;
#[cfg(test)]
mod crawl_form_buttons_tests;
#[cfg(test)]
mod crawl_lookalike_tests;
#[cfg(test)]
mod crawl_order_tests;
#[cfg(test)]
mod crawl_steps_tests;
#[cfg(test)]
mod discovered_pages_tests;
#[cfg(test)]
mod dom_route_tests;
#[cfg(test)]
mod early_passive_tests;
#[cfg(test)]
mod folder_copies_tests;
#[cfg(test)]
mod form_token_tests;
#[cfg(test)]
mod fuzz_tests;
#[cfg(test)]
mod issue_texts_tests;
#[cfg(test)]
mod jwt_tests;
#[cfg(test)]
mod late_links_tests;
#[cfg(test)]
mod page_path_tests;
#[cfg(test)]
mod redirected_form_tests;
#[cfg(test)]
mod rest_scan_tests;
#[cfg(test)]
mod self_register_tests;
#[cfg(test)]
mod session_watch_tests;
#[cfg(test)]
mod sign_scan_tests;
#[cfg(test)]
mod site_graph_tests;
#[cfg(test)]
mod stopped_scan_tests;
#[cfg(test)]
mod stored_copies_tests;
#[cfg(test)]
mod target_health_tests;
#[cfg(test)]
mod tasks_tests;
#[cfg(test)]
mod visitor_crawl_tests;
#[cfg(test)]
mod wsdl_tests;
