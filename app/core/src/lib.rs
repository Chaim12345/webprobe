//! WebProbe engine: proxy, scanner, Intruder, session handling, project
//! files and the other tools, with no user interface. The desktop app
//! (`webprobe`) is one front end on top of it; a headless runner or an API
//! server can be another.

pub mod ai;
pub use webprobe_bambda::bambda;
pub mod bambda_active;
pub mod bambda_import;
pub use webprobe_bambda::bambda_library;
pub mod bambda_rows;
pub mod bambda_scan;
pub use webprobe_bcheck::bcheck;
pub mod bcheck_library;
#[cfg(feature = "agent")]
pub use webprobe_engine::agent;
#[cfg(feature = "agent")]
pub mod agent_access;
#[cfg(feature = "agent")]
pub mod agent_tools;
pub use webprobe_engine::api_client;
pub use webprobe_engine::api_defs;
pub use webprobe_engine::api_workbench;
pub use webprobe_engine::audit_plan;
pub use webprobe_engine::authn;
pub use webprobe_engine::authz;
pub use webprobe_engine::collection_security;
#[cfg(feature = "agent")]
pub mod mcp_server;
#[cfg(feature = "agent")]
pub mod openapi;
pub use webprobe_engine::burp_config;
pub use webprobe_engine::burp_items;
pub use webprobe_engine::burp_project;
pub use webprobe_engine::ca_export;
pub use webprobe_engine::clickbandit;
pub use webprobe_engine::conversion_tags;
pub use webprobe_support::copy_curl;
pub use webprobe_support::csrf_poc;
pub mod collab_pump;
pub use webprobe_collab::collaborator;
pub use webprobe_engine::body_convert;
pub use webprobe_engine::crawl;
pub use webprobe_engine::crawl_live;
pub use webprobe_engine::crawl_login;
pub use webprobe_engine::crawled_pages;
pub use webprobe_engine::cve_list;
pub use webprobe_engine::discovery;
pub use webprobe_engine::exclusions;
pub use webprobe_engine::ext_ai;
pub use webprobe_engine::ext_calls;
pub use webprobe_engine::ext_host;
#[cfg(feature = "wasm-ext")]
pub mod fast_script;
pub use webprobe_engine::fast_send;
pub use webprobe_engine::forbidden_bypass;
pub use webprobe_engine::fuzz;
pub use webprobe_engine::graphql;
pub use webprobe_engine::iis_short_names;
pub use webprobe_engine::js_recon;
pub use webprobe_engine::jwt_editor;
pub use webprobe_engine::jwt_keys;
pub use webprobe_engine::load_probe;
pub use webprobe_engine::log_expr;
pub use webprobe_engine::logger_export;
pub use webprobe_engine::mr_script;
pub use webprobe_engine::param_discovery;
pub use webprobe_engine::param_issues;
pub use webprobe_engine::port_scan;
pub use webprobe_engine::recon;
pub use webprobe_engine::render_page;
/// The smuggling and desync checks on one chosen request.
pub use webprobe_engine::scan::smuggling_probe;
pub use webprobe_engine::sensitive;
pub use webprobe_engine::steady;
pub use webprobe_engine::subdomains;
pub use webprobe_engine::tech_detect;
pub use webprobe_engine::tool_settings;
pub use webprobe_engine::vhost_discovery;
pub use webprobe_engine::viewstate;
pub use webprobe_ext_process::ext_process;
pub use webprobe_session::cookie_jar;
mod bapp_bundle;
/// The online BApp Store: the list, downloads and installs.
pub mod bapp_file;
pub mod bapp_store;
pub mod ext_store;
#[cfg(feature = "wasm-ext")]
pub mod ext_wasm;
pub use webprobe_h2::h2;
pub use webprobe_h2::h2_server;
#[cfg(test)]
mod h2_server_tests;
pub mod headless;
pub use webprobe_collab::interactsh;
pub use webprobe_inspector::inspector;
use webprobe_primitives::idle_backoff;
pub use webprobe_session::history;
#[cfg(test)]
mod intercept_release_tests;
pub use webprobe_engine::intruder_run;
pub use webprobe_engine::keystore;
pub use webprobe_engine::live_active;
pub use webprobe_engine::redirect_follow;
pub use webprobe_intruder::{byte_text, counted, intruder};
pub use webprobe_js_static::js_static;
#[cfg(test)]
mod jwt_tests;
pub use webprobe_primitives::strict_chunked;
pub use webprobe_primitives::strict_request;
// Stage A (#37) and phase 1 crate split: acyclic leaf modules extracted to
// their own crates. Re-exported so `webprobe_core::<module>` paths are
// unchanged.
pub use webprobe_analysis::analysis;
pub use webprobe_codec::codec;
pub use webprobe_codec::{arg_ops, decoder_ops, steps};
pub use webprobe_support::{
    body, browser_sandbox, charset, child_env, compare, curl, diagnostics, dns, driven_browser,
    ext, files, graphql_ws, grpc, hash_list, hist, intercept_rules, jdk, jwt, logger, maven,
    method_filter, mime, notice, organizer, paths, payload_lists, program, redirect, sandbox,
    seq_bits, streaming, sync, text_edit, tls, util,
};
// Phase 1 crate split: analysis logic (analysis, rules) and the Burp audit
// checks live in the webprobe-analysis crate downstream of support.
// Re-exported so `webprobe_core::<module>` paths are unchanged.
pub use webprobe_analysis::{burp_checks, rules};
pub use webprobe_xss as xss;
// Crate split (2026-12-03): variations is its own crate now (it uses
// webprobe_support::util, so the re-export shim lives here, not in support,
// to keep the dependency graph acyclic). `webprobe_core::variations` paths
// are unchanged.
pub use webprobe_variations as variations;

pub mod group_exchange;
pub(crate) mod h2_group;
#[cfg(test)]
mod intruder_run_edge_tests;
pub use webprobe_collab::oob;
pub use webprobe_engine::macros;
pub use webprobe_engine::net;
pub use webprobe_engine::project;
pub use webprobe_engine::project_files;
pub use webprobe_repeater_run::repeater_run;
pub use webprobe_scan_state::passive_state;
pub use webprobe_upstream::ntlm;
#[cfg(test)]
mod request_reader_tests;
pub mod rest_api;
pub mod scan_request;
pub use webprobe_engine::reflection;
pub use webprobe_engine::resource_pool;
pub use webprobe_engine::saved_items;
pub use webprobe_engine::scan;
pub use webprobe_engine::scan_config;
pub use webprobe_engine::scan_library;
pub use webprobe_engine::scan_library_builtin;
pub use webprobe_engine::scan_send;
pub use webprobe_engine::search;
pub use webprobe_engine::semantic_diff;
pub use webprobe_engine::signing;
pub use webprobe_engine::simulate_testing;
pub use webprobe_engine::site_graph;
pub use webprobe_rt::rt;
pub use webprobe_scan_state::scan_run;
pub mod send_group;
pub use webprobe_setup_page::setup_page;
pub mod sitemap_compare;
pub use webprobe_stored::stored;
#[cfg(test)]
mod large_body_tests;
#[cfg(test)]
mod streaming_tests;
pub use webprobe_engine::target_analysis;
pub use webprobe_engine::tasks;
pub use webprobe_engine::traffic_log;
pub use webprobe_tls_cert::tls_cert;
pub use webprobe_upstream::upstream;
mod util_tests;
pub use webprobe_session::ws_history;
pub mod ws_repeater;
#[cfg(test)]
mod ws_repeater_tests;
pub use webprobe_session::ws_rules;
#[cfg(test)]
mod ws_tests;

#[cfg(test)]
mod framing_fixtures_tests;
#[cfg(test)]
mod framing_keepalive_tests;
#[cfg(test)]
#[cfg(test)]
mod parser_fuzz_tests;
#[cfg(test)]
mod parser_property_tests;
#[cfg(test)]
mod strict_chunked_tests;
#[cfg(test)]
mod strict_request_tests;

pub use webprobe_engine::host_probe_state;

// Experimental, fixture-only primitives. No production budget defaults.

/// Register every process-wide seam the engine exposes to its front ends:
/// the scanner hooks `net` calls on proxied exchanges, the task runner's
/// scan operations, the check-catalogue lookup used by scan configurations,
/// and the browser crawl driver. The desktop app and the headless runner
/// call this once at start-up, before the first `net::Shared`; calling it
/// twice is harmless (each seam keeps its first registration).
///
/// The scan checks are not registered here: they are in crates above the
/// engine that core does not depend on, so that a change in a check does not
/// compile core again. A program that scans also calls
/// `webprobe_active_checks::register` and `webprobe_passive_checks::register`;
/// without them an audit fails with an error.
pub fn register_runtime() {
    scan::register_scan_hooks();
    scan::register_task_ops();
    scan::register_type_checks();
    headless::register_browser_crawl();
    headless::register_definition_reader();
    bambda_scan::register_post_scan();
    bambda_import::register();
    conversion_tags::install();
    #[cfg(feature = "wasm-ext")]
    fast_script::register();
    #[cfg(feature = "agent")]
    agent_tools::register();
}
