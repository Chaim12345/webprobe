// Split from scan.rs (L5, issue #35): scan is now a module directory.

use crate::net::{self, HistEntry, Shared};
pub use insertion::{
    InsertionPoint, IpKind, audit_points, burp_point_count, inject, inject_payload,
    inject_payload_bytes, inject_written,
};
pub mod audit_log;
pub mod audit_ranges;
/// #1031: per-item audit phases and insertion points for the Dashboard.
pub mod audit_record;
pub use audit_log::{
    AuditLogAction, AuditLogEntry, audit_log_clear, audit_log_note_deleted,
    audit_log_note_evidence, audit_log_note_found, audit_log_restore, audit_log_revision,
    audit_log_rows, audit_log_set_comment,
};
pub use insertion::{NameSite, SYNTH_REFERER, insertion_points};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use webprobe_support::util;

/// Burp active-check families ported for D-02 (PHP echo-based code
/// injection, stored XSS, client-side template injection, the out-of-band
/// half of XML injection): pure functions over send closures.
#[path = "../active_checks.rs"]
pub mod active_checks;
/// Insertion points: Burp's point types, builder, vetoes, payload placement
/// and point wording (burp.Zbg8, Zuq, Zwez, Zfw9, Zsg0).
#[path = "../insertion.rs"]
pub mod insertion;
/// Content security policy issues (burp.Zxr9 / Zupz / Zifp).
pub mod timing;

/// The one metadata record every check registry exposes (AR-10 / F14).
mod registry;
pub use registry::*;

mod issue_types;
pub use issue_types::mk_point;
pub use issue_types::*;

mod audit_queue;
mod extension_points;
pub use extension_points::extension_points;
mod folder_copies;
mod merged_locations;
pub use merged_locations::MULTIPLE_LOCATIONS;
pub mod passive_merge;
pub use passive_merge::*;

mod passive_helpers;
pub use passive_helpers::*;

mod passive_entry;
pub use passive_entry::*;

pub mod bcheck_checks;
/// The scan context and the check interfaces: below both the driver and the
/// checks.
mod check_context;
mod check_def;
mod check_interface;
mod graphql_probe;
pub mod host_response;
mod registered;
#[cfg(test)]
mod registered_tests;
/// The smuggling and desync checks on one chosen request.
pub mod smuggling_probe;
mod smuggling_send;
mod stored_base;
pub use check_context::*;
pub use check_def::*;
pub use check_interface::*;
pub use graphql_probe::*;
pub use registered::*;
pub use smuggling_send::*;
pub use stored_base::*;
mod api_definitions;
pub use api_definitions::{DefinitionReader, Operation, Unreadable, register_definition_reader};
mod early_passive;
mod engine;
mod hooks;
mod late_items;
pub mod moved_params;
mod page_path;
mod session_watch;
mod state;
mod target_health;
mod time_limit;
pub use engine::*;
pub use hooks::*;
pub use state::*;
pub use time_limit::TimeLimit;

mod checks_header_redirect;
pub use checks_header_redirect::*;

mod checks_traversal;
pub use checks_traversal::*;

mod checks_xxe;
pub use checks_xxe::*;

mod checks_csrf;
pub use checks_csrf::*;

mod checks_link_file;
pub use checks_link_file::*;

mod url_part;
pub use url_part::*;

mod checks_ssi_ssti;
pub use checks_ssi_ssti::*;

mod checks_sql;
pub use checks_sql::*;

mod error_pages;
pub use error_pages::{error_pages, is_content};

mod checks_transform;
pub use checks_transform::*;

mod checks_ldap_xml;
pub use checks_ldap_xml::*;

mod detect_misc;
pub use detect_misc::*;
pub use webprobe_support::tasks::SmtpOob;

mod request_builders;
pub use request_builders::reflected_xss_severity;
pub use request_builders::*;

#[cfg(test)]
mod passive_helpers_tests;

#[cfg(test)]
mod manual_issue_tests;
