// Active-scan check interface and registry.
//
// `start_active_scan` (scan.rs) is a short driver: it fetches the baseline,
// builds a `ScanCtx`, runs every `PointCheck` of `POINT_CHECKS` on each
// insertion point and then every `RequestCheck` of `REQUEST_CHECKS` once.
// Burp models the same split: insertion-point checks (burp.Zi6p, Zp3a, ...)
// versus per-request and per-host checks (burp.Zs6x TRACE, the APH_ OpenAPI
// checks).
//
// Each check wraps one of the pure `run_*_check(value, baseline, ..., send)`
// functions in scan.rs / active_checks.rs / xss.rs / burp_checks.rs without
// changing them. The bodies below are the blocks that used to sit inline in
// `start_active_scan`, in the same order and under the same conditions: the
// order matters because later checks see the state earlier ones leave
// (`sqli_reported`, the stored-echo markers, the Collaborator slots used) and
// it decides which of two duplicate issues is reported first.

// What the check files take with `use super::*`: the scanner base and the
// names it uses.
pub(crate) use crate::net;
pub use crate::net::{HistEntry, Shared};
pub use std::sync::Arc;
pub use std::sync::atomic::Ordering;
pub use webprobe_engine_base::scan::*;
pub use webprobe_support::util;

#[path = "cache_checks.rs"]
pub mod cache;

mod access_checks;
mod api_checks;
mod callout;
mod client_state_checks;
mod code_echo_checks;
mod collaborator_everywhere;
mod crypto_checks;
mod cswsh_checks;
mod dom;
mod dom_stored_stage;
mod evidence;
mod extra_checks;
mod frequent_points;
mod graphql;
mod graphql_extra_checks;
mod grpc_checks;
mod idor_by_name;
mod idor_checks;
mod js_expression;
pub use js_expression::JsExpression;
mod json_markup_xss;
mod jsonp_checks;
mod jwt_extra_checks;
mod jwt_kid;
mod llm_checks;
mod markdown_xss;
mod mass_assignment;
mod mass_assignment_new;
mod named_vuln_checks;
mod noise;
mod nosql_checks;
mod oauth_checks;
mod oob_slots;
mod point_checks;
mod point_order;
mod proto_pollution_checks;
mod race_checks;
mod request_checks;
mod reset_flow_checks;
mod session_checks;
mod sql_collaborator;
mod sspp_checks;
mod ssrf_checks;
mod stored_input;
mod stored_template;
mod tables;
mod template_collaborator;
mod time_checks;
mod tls_protocol_checks;
mod upload_checks;
mod xxe_collaborator;
mod xxe_in_value;

pub use access_checks::*;
pub use api_checks::*;
pub use client_state_checks::*;
pub use code_echo_checks::*;
pub use collaborator_everywhere::*;
pub use crypto_checks::*;
pub use cswsh_checks::*;
pub use dom::*;
pub use dom_stored_stage::*;
pub use evidence::*;
pub use extra_checks::*;
pub use frequent_points::*;
pub use graphql::*;
pub use graphql_extra_checks::*;
pub use grpc_checks::*;
pub use idor_checks::*;
pub use json_markup_xss::*;
pub use jsonp_checks::*;
pub use jwt_extra_checks::*;
pub use llm_checks::*;
pub use markdown_xss::*;
pub use mass_assignment::*;
pub use named_vuln_checks::*;
pub use nosql_checks::*;
pub use oauth_checks::*;
pub use point_checks::*;
pub use proto_pollution_checks::*;
pub use race_checks::*;
pub use request_checks::*;
pub use reset_flow_checks::*;
pub use session_checks::*;
pub use sspp_checks::*;
pub use ssrf_checks::*;
pub use stored_input::*;
pub use tables::*;
pub use time_checks::*;
pub use tls_protocol_checks::*;
pub use upload_checks::*;
pub use xxe_in_value::{ExpansionInValue, XxeInValue};

/// The table [`webprobe_engine_base::scan::register_active_checks`] takes.
static CHECKS: ActiveChecks = ActiveChecks {
    point: POINT_CHECKS,
    stored: STORED_CHECKS,
    request: REQUEST_CHECKS,
    slots_for: oob_slots::slots_for,
    extra_slots: oob_slots::extra_slots,
    run_stored_seeding,
    run_point_checks,
    run_point_checks_counted,
    run_request_checks,
    run_extension_checks,
    with_beside_checks: |cx, audit| with_beside_checks(cx, audit),
    defer_beside_checks: |shared| Box::new(defer_beside_checks(shared)),
    sweep_retrievals,
    run_stored_stage,
    run_access_stage,
    run_dom_stored_stage,
};

/// Register the active checks; call once at start-up, before the first scan.
/// Calling it twice is harmless.
pub fn register() {
    register_active_checks(&CHECKS);
}

#[cfg(test)]
mod extension_point_tests;
#[cfg(test)]
mod extra_control_tests;
#[cfg(test)]
mod false_alarm_tests;
#[cfg(test)]
mod from_engine;
#[cfg(test)]
mod graphql_tests;
#[cfg(test)]
mod insertion_tests;
#[cfg(test)]
mod named_vuln_tests;
#[cfg(test)]
mod registration_tests;
#[cfg(test)]
mod scan_tests;
#[cfg(test)]
mod smuggling_probe_tests;
#[cfg(test)]
mod task_owner_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod timing_gate_tests;
