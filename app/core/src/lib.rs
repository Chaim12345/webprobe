//! WebProbe engine: proxy, scanner, Intruder, session handling, project
//! files and the other tools, with no user interface. The desktop app
//! (`webprobe`) is one front end on top of it; a headless runner or an API
//! server can be another.

pub mod ai;
pub use webprobe_bambda::bambda;
pub mod bambda_active;
pub use webprobe_bambda::bambda_library;
pub mod bambda_rows;
pub mod bambda_scan;
pub use webprobe_bcheck::bcheck;
pub use webprobe_burp_checks::burp_checks;
pub mod burp_config;
pub mod collab_pump;
pub use webprobe_collab::collaborator;
pub use webprobe_session::cookie_jar;
pub mod crawl;
pub mod ext_calls;
pub mod ext_host;
pub use webprobe_ext_process::ext_process;
pub mod ext_store;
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
pub use webprobe_intruder::intruder;
pub mod intruder_run;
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
pub use webprobe_codec::decoder_ops;
pub use webprobe_support::{
    body, charset, compare, diagnostics, hash_list, intercept_rules, jwt, logger, mime, notice,
    organizer, paths, rules, sandbox, seq_bits, streaming, sync, tls, util,
};
pub use webprobe_variations::variations;
pub use webprobe_xss::xss;

pub mod group_exchange;
pub(crate) mod h2_group;
#[cfg(test)]
mod intruder_run_edge_tests;
pub mod macros;
pub mod net;
pub use webprobe_collab::oob;
pub use webprobe_scan_state::passive_state;
pub use webprobe_upstream::ntlm;
pub mod project;
pub mod project_files;
pub use webprobe_repeater_run::repeater_run;
#[cfg(test)]
mod request_reader_tests;
pub mod rest_api;
pub use webprobe_rt::rt;
pub mod scan;
pub mod scan_config;
pub mod scan_library;
pub use webprobe_scan_state::scan_run;
pub mod scan_send;
pub mod send_group;
pub use webprobe_setup_page::setup_page;
pub mod sitemap_compare;
pub use webprobe_stored::stored;
#[cfg(test)]
mod streaming_tests;
pub mod tasks;
pub use webprobe_tls_cert::tls_cert;
pub use webprobe_upstream::upstream;
pub(crate) use webprobe_url_payloads::url_payloads;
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
mod fuzz_tests;
#[cfg(test)]
mod parser_fuzz_tests;
#[cfg(test)]
mod parser_property_tests;
#[cfg(test)]
mod strict_chunked_tests;
#[cfg(test)]
mod strict_request_tests;

pub mod host_probe_state;

// Experimental, fixture-only primitives. No production budget defaults.
#[cfg(test)]
mod scan_budget;

#[cfg(test)]
mod scan_resolver;

#[cfg(test)]
mod scan_lifecycle;

/// Register every process-wide seam the engine exposes to its front ends:
/// the scanner hooks `net` calls on proxied exchanges, the task runner's
/// scan operations, the check-catalogue lookup used by scan configurations,
/// and the browser crawl driver. The desktop app and the headless runner
/// call this once at start-up, before the first `net::Shared`; calling it
/// twice is harmless (each seam keeps its first registration).
pub fn register_runtime() {
    scan::register_scan_hooks();
    scan::register_task_ops();
    scan::register_type_checks();
    headless::register_browser_crawl();
    bambda_scan::register_post_scan();
}
