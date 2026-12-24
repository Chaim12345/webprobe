// Split from scan.rs (L5, issue #35): scan is now a module directory.

use crate::net::{self, HistEntry, Shared};
pub use insertion::{
    InsertionPoint, IpKind, audit_points, burp_point_count, inject, inject_payload,
    inject_payload_bytes,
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
/// The active-scan check interface (`PointCheck`, `RequestCheck`), the check
/// registries and the scan context `start_active_scan` drives them with.
#[path = "../scan_checks/mod.rs"]
pub mod checks;
#[path = "../csp.rs"]
pub mod csp;
/// Insertion points: Burp's point types, builder, vetoes, payload placement
/// and point wording (burp.Zbg8, Zuq, Zwez, Zfw9, Zsg0).
#[path = "../insertion.rs"]
pub mod insertion;
/// NX-11: the script mining passive checks (WebProbe's own).
pub mod js_mining;
/// Content security policy issues (burp.Zxr9 / Zupz / Zifp).
#[path = "../passive_pack.rs"]
pub mod pack;
/// Passive checks, one registered unit each (R-04), and the metadata
/// catalogue derived from that registry.
#[path = "../passive_checks.rs"]
pub mod passive_checks;
pub use passive_checks::check_library;
#[path = "../retirejs.rs"]
pub mod retirejs;
pub mod timing;

mod passive_library;
pub use passive_library::*;

/// The one metadata record every check registry exposes (AR-10 / F14).
mod registry;
pub use registry::*;

mod issue_types;
pub use issue_types::mk_point;
pub use issue_types::*;

mod passive_merge;
pub use passive_merge::*;

mod passive_helpers;
pub use passive_helpers::*;

mod passive_entry;
pub use passive_entry::*;

pub mod bcheck_checks;
/// The scan context and the check interfaces: below both the driver and the
/// checks.
mod check_context;
mod check_interface;
mod stored_base;
pub use check_context::*;
pub use check_interface::*;
pub use stored_base::*;
mod engine;
mod hooks;
pub mod moved_params;
mod state;
pub use engine::*;
pub use hooks::*;
pub use state::*;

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

mod checks_ssi_ssti;
pub use checks_ssi_ssti::*;

mod checks_sql;
pub use checks_sql::*;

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
mod tests;

#[cfg(test)]
mod manual_issue_tests;
#[cfg(test)]
mod passive_library_tests;
