// Split from net.rs (L5, issue #35): net is now a module directory.

/// One captured WebSocket frame or handshake record.
pub use webprobe_session::ws_history::{WsEntry, WsRow};
use webprobe_support::sync::Mutex;
use webprobe_support::util;

// Marker parsing moved to intruder (L8, #38); keep the old net path working.
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};
pub use webprobe_intruder::intruder::{MarkerSeg, parse_markers};

thread_local! {
    static TOOL: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    /// The scan task run this thread works for (#1428), part of the send
    /// context: [`SendContext::capture`] carries it to the threads a scan
    /// starts.
    static TASK_RUN: std::cell::RefCell<Option<TaskRunRef>> = const { std::cell::RefCell::new(None) };
    /// A scan or crawl task's own (connect, normal) timeouts in ms
    /// (`*_project_option_overrides`), part of the send context too.
    static TASK_TIMEOUTS: std::cell::Cell<(Option<u64>, Option<u64>)> = const { std::cell::Cell::new((None, None)) };
    /// The request this thread audits, part of the send context too.
    static AUDITED: std::cell::RefCell<Option<Audited>> = const { std::cell::RefCell::new(None) };
    /// Scanner requests this thread sent, and those that got no response
    /// (a timeout or a connection failure): how an audit check tells it
    /// failed (`scanner.error_handling`).
    static SCANNER_SENDS: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
}

/// This thread's Scanner requests so far: (sent, failed).
pub fn scanner_sends() -> (u64, u64) {
    SCANNER_SENDS.with(|c| c.get())
}

pub(crate) fn count_scanner_send(failed: bool) {
    SCANNER_SENDS.with(|c| {
        let (sent, bad) = c.get();
        c.set((sent + 1, bad + u64::from(failed)));
    });
}

/// The request this thread sent last got an answer that says nothing about
/// it: it counts as failed.
pub(crate) fn fail_last_scanner_send() {
    SCANNER_SENDS.with(|c| {
        let (sent, bad) = c.get();
        c.set((sent, (bad + 1).min(sent)));
    });
}

/// The calling thread's task timeouts (connect, normal; ms), None where
/// the project's apply.
pub fn task_timeouts() -> (Option<u64>, Option<u64>) {
    TASK_TIMEOUTS.with(|t| t.get())
}

/// While alive, this thread's sends use a scan or crawl task's own connect
/// and normal timeouts (`scanner.audit_project_option_overrides`,
/// `crawler.crawl_project_option_overrides`); None keeps the project's.
/// [`SendContext::capture`] carries them to the task's worker threads.
pub struct TaskTimeouts {
    before: (Option<u64>, Option<u64>),
}

impl TaskTimeouts {
    pub fn enter(connect_ms: Option<u64>, normal_ms: Option<u64>) -> Self {
        let before = TASK_TIMEOUTS.with(|t| t.replace((connect_ms, normal_ms)));
        TaskTimeouts { before }
    }
}

impl Drop for TaskTimeouts {
    fn drop(&mut self) {
        TASK_TIMEOUTS.with(|t| t.set(self.before));
    }
}

/// The request an audit started from (#1806). What a check changed in it is
/// the check's payload, or a cookie it left out on purpose: the cookie jar
/// and the session rules update the rest.
#[derive(Clone, Debug, PartialEq)]
pub struct Audited(Arc<Vec<u8>>);

impl Audited {
    /// Cookie `name` of `request` is as the audit found it.
    fn left_cookie(&self, request: &[u8], name: &str) -> bool {
        let values = |raw: &[u8]| -> Vec<String> {
            let header = util::get_header(&util::parse_http(raw).headers, "Cookie");
            (header.unwrap_or_default().split(';'))
                .filter_map(|c| c.split_once('='))
                .filter(|(n, _)| n.trim() == name)
                .map(|(_, v)| v.trim().to_string())
                .collect()
        };
        values(request) == values(&self.0)
    }

    /// Parameter `name` of `request` is as the audit found it.
    fn left_param(&self, request: &[u8], name: &str) -> bool {
        crate::macros::param_values(request, name) == crate::macros::param_values(&self.0, name)
    }

    /// The request the audit started from.
    pub(crate) fn request(&self) -> &[u8] {
        &self.0
    }

    /// Header `name` of `request` is as the audit found it.
    fn left_header(&self, request: &[u8], name: &str) -> bool {
        let values = |raw: &[u8]| -> Vec<String> {
            let headers = util::parse_http(raw).headers.into_iter();
            headers
                .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
                .collect()
        };
        values(request) == values(&self.0)
    }
}

/// While alive, this thread's Scanner sends belong to an audit of `request`;
/// [`SendContext::capture`] carries that to the threads the audit starts.
pub fn audit_of(request: &[u8]) -> AuditScope {
    enter_audit(Some(Audited(Arc::new(request.to_vec()))))
}

fn enter_audit(audited: Option<Audited>) -> AuditScope {
    AuditScope(AUDITED.with(|a| a.replace(audited)))
}

/// Puts back what the thread audited before when dropped.
pub struct AuditScope(Option<Audited>);

impl Drop for AuditScope {
    fn drop(&mut self) {
        let previous = self.0.take();
        AUDITED.with(|a| *a.borrow_mut() = previous);
    }
}

/// A task run held by a send context: equal when it is the same run.
#[derive(Clone)]
pub struct TaskRunRef(pub Arc<webprobe_scan_state::scan_run::TaskRun>);

impl PartialEq for TaskRunRef {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl std::fmt::Debug for TaskRunRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TaskRunRef")
    }
}

/// The task run the calling thread works for, if any; registered as the
/// scan state's run resolver.
pub fn current_task_run() -> Option<Arc<webprobe_scan_state::scan_run::TaskRun>> {
    TASK_RUN.with(|r| r.borrow().as_ref().map(|r| Arc::clone(&r.0)))
}

/// Work for `run` on this thread until the guard drops; the send context
/// captured meanwhile carries it to the threads the work starts.
pub fn enter_task_run(run: Arc<webprobe_scan_state::scan_run::TaskRun>) -> TaskRunScope {
    webprobe_scan_state::scan_run::set_run_resolver(current_task_run);
    TaskRunScope(TASK_RUN.with(|r| r.replace(Some(TaskRunRef(run)))))
}

/// Puts back the thread's previous task run when dropped.
pub struct TaskRunScope(Option<TaskRunRef>);

impl Drop for TaskRunScope {
    fn drop(&mut self) {
        let previous = self.0.take();
        TASK_RUN.with(|r| *r.borrow_mut() = previous);
    }
}

pub mod check_stats;
mod types;
pub use types::*;

mod match_replace;
pub use match_replace::*;

mod session;
pub use session::*;

mod scope_rules;
pub use scope_rules::*;

mod shared;
pub use shared::*;

mod http_io;
pub use http_io::*;

mod upstream_conn;
pub use upstream_conn::*;

mod hist;
pub use hist::*;
mod live_audit;
pub use live_audit::*;
mod found_forms;
pub use found_forms::{FoundForm, FoundForms};
mod live_tasks;
pub use live_tasks::*;

mod rule_text;
mod scan_hooks;
pub(crate) mod scan_reuse;
mod send;
mod send_abort;
mod send_stages;
pub use rule_text::*;
pub use scan_hooks::*;
pub use send::*;
pub use send_abort::abort_scanner_sends;
pub use send_stages::{Outgoing, after_receive, before_send};

pub use webprobe_support::io_traits::*;

mod conn_reuse;
pub use conn_reuse::*;
pub mod interim;

mod api_auth;
mod ntlm_auth;
mod rule_auth;
mod rule_edits;
pub use rule_auth::{AUTH_ACTION, OAuthTokens, oauth_tokens, send_token_request};
pub(crate) use rule_edits::set_value_action;
pub use rule_edits::{Add, MATCH_REPLACE, SET_VALUES, UPDATE_HEADER};
pub mod platform_auth;
mod proxy_ntlm;
#[cfg(test)]
mod rule_auth_tests;
pub use api_auth::{AuthRefresher, add_api_session, clear_api_sessions};
pub(crate) mod late_links;
#[cfg(test)]
mod late_links_tests;
mod log_store;
#[cfg(test)]
mod send_stages_tests;
mod tool_hooks;
#[cfg(test)]
mod tool_hooks_tests;
mod tool_log;
pub mod traffic_log;
#[cfg(test)]
mod ws_steps_tests;
pub use log_store::*;
pub use tool_log::*;
mod ui_events;
pub use ui_events::*;
mod tool_state;
pub use tool_state::*;

mod accept_wait;
mod engine;
// Burp's local error page for a message the proxy does not pass on.
mod error_page;
pub use engine::*;
mod large_body;
mod open_rows;
mod proxy_exchange;
use large_body::body_limit;
pub use large_body::set_body_limit;
pub use open_rows::{OpenRowsSlot, SHOWN_AFTER, ShownOpen, close_open_rows, is_open_row};
mod ext_source;
pub use ext_source::*;

mod url_helpers;
pub use url_helpers::*;

mod intercept;
pub use intercept::*;

mod ws;
pub use ws::*;
mod ws_client;
pub use ws_client::*;
mod service_client;
pub use service_client::{ServiceError, ask_service};
mod conn_state;
mod egress_state;
mod id_counters;
pub mod issue_owners;
pub mod issue_store;
pub mod made_tabs;
pub mod organizer_store;
mod scan_settings;
mod wake_state;
mod ws_state;
pub use scan_settings::{DEFAULT_SCAN_CONCURRENCY, MAX_SCAN_CONCURRENCY, ScanSettings};
mod crawl_state;
mod match_replace_state;
pub use crawl_state::CrawlState;
mod event_log;
pub use event_log::{
    EVENT_LOG_MAX, EventRecord, EventType, classify_source, classify_type, event_log_rows,
    event_log_version,
};
pub use id_counters::IdCounters;
pub use match_replace_state::MatchReplaceState;
pub use wake_state::WakeState;
mod session_state;
pub mod session_trace;
pub use egress_state::EgressState;
pub use session_state::SessionState;
mod intercept_state;
pub use conn_state::ConnState;
pub use intercept_state::InterceptState;
mod direct_tls;
mod listen_state;
pub use listen_state::{ListenState, Redirect};
mod listener_tls;
#[cfg(test)]
mod listener_tls_tests;
pub(crate) use listener_tls::listener_tls_config;
pub use listener_tls::{
    CertificateMode, ListenerTls, ListenerTlsError, import_listener_tls,
    listener_certificate_waits, listener_tls, listeners_tls, move_listener_tls,
    restore_listeners_tls, set_listener_tls,
};
pub use ws_state::WsState;

pub mod legacy_tls;
mod tls_client;
pub mod tls_pass;
pub mod tls_seen;
pub use tls_client::*;

mod out_of_scope;
mod sni;
// F-22: the agent's one-shot transport port (CTO-D04), only with the
// engine's `agent` feature; the default build compiles none of it.
#[cfg(feature = "agent")]
pub mod oneshot;
pub use out_of_scope::{
    OutOfScopeRequests, OutOfScopeScope, out_of_scope_drop, out_of_scope_requests,
    set_out_of_scope_requests,
};
#[cfg(any(test, feature = "test-support"))]
mod sni_lab_tests;
pub use sni::{NO_SERVER_NAME, config_naming, effective_server_name_with, sni_name_ok};
#[cfg(any(test, feature = "test-support"))]
pub use sni_lab_tests::{SniLog, tls_sni_lab};

#[cfg(test)]
mod intercept_all_tests;

#[cfg(test)]
mod conn_reuse_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod tool_log_tests;

#[cfg(test)]
mod cookie_jar_tests;

#[cfg(test)]
mod session_rule_tests;
#[cfg(test)]
mod sign_rule_tests;

#[cfg(test)]
mod read_request_tests;

#[cfg(test)]
mod read_response_head_tests;

#[cfg(test)]
mod timeouts_tests;
#[cfg(test)]
mod wake_tests;

#[cfg(test)]
mod replay_safety_tests;

#[cfg(test)]
mod url_scope_tests;

#[cfg(test)]
mod h2_measure_tests;
#[cfg(test)]
pub(crate) mod h2_share_tests;
#[cfg(test)]
mod h3_tests;
#[cfg(test)]
mod hist_tests;
#[cfg(test)]
mod http2_switch_tests;
#[cfg(test)]
mod request_options_tests;

#[cfg(test)]
mod shared_defaults_tests;

#[cfg(test)]
mod tool_state_tests;

/// Experimental inherited-context seam only. No production send policy changes.
/// Wrappers check status without charging: transport accounting is a separate
/// unified patch, and this seam is not evidence of byte/attempt limits.
#[cfg(test)]
pub fn scanner_send_admission(shared: &Shared) -> Result<(), scanner_io::BudgetError> {
    use crate::scan_lifecycle::{ExecutionContext, captured};
    let inherited = captured();
    // TOOL is a display/session label, not experimental admission evidence.
    // Unmigrated production callers retain legacy behavior in cfg(test) builds.
    // Migrated callers must carry the explicit expected-scanner marker.
    if inherited.is_none() && !scanner_io::expected() {
        return Ok(());
    }
    let context = inherited.ok_or(scanner_io::BudgetError::ContextMissing)?;
    loop {
        context
            .validate(shared)
            .map_err(|_| scanner_io::BudgetError::ContextStale)?;
        if let ExecutionContext::Budgeted(permit) = &context {
            permit
                .ledger()
                .reserve(&[])
                .map_err(|_| scanner_io::BudgetError::LedgerDenied)?;
        }
        if !shared.scan.run().paused.load(Ordering::SeqCst) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
#[cfg(test)]
mod inherited_context_tests;
#[cfg(test)]
mod proxy_exits_tests;
#[cfg(test)]
mod received_tests;

#[cfg(test)]
pub mod scanner_io;
