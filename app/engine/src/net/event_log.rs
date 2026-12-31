//! #1336 item 1: Burp's Event log rows (Time, Type, Source, Message),
//! after its documented table
//! (https://portswigger.net/burp/documentation/desktop/running-scans/results/event-log):
//! each event has a type (Critical, Error, Info, Debug), the tool or task
//! that raised it, and, when a scan task raised it, that task, so the
//! Dashboard's task cards show only their own events. The status bar's
//! Event log window is the project-level view and shows them all.
//!
//! Kept beside the plain-text `Shared::events` lines (which existing
//! readers and tests still use); both are filled by `Shared::log`. What
//! `Shared::log_traffic` says of all traffic is only here.

use super::Shared;
use std::collections::VecDeque;
use webprobe_support::sync::Mutex;

crate::net::tool_slot!(
    /// The Event log rows, oldest first; bounded like the text lines.
    EventLog(Mutex<EventLogRows>)
);

/// How many events the Event log keeps (the text log's cap).
pub const EVENT_LOG_MAX: usize = 500;

/// Burp's event types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventType {
    Critical,
    Error,
    Info,
    Debug,
}

impl EventType {
    pub const ALL: [EventType; 4] = [
        EventType::Critical,
        EventType::Error,
        EventType::Info,
        EventType::Debug,
    ];

    /// The "Type" cell and filter label.
    pub fn label(self) -> &'static str {
        match self {
            EventType::Critical => "Critical",
            EventType::Error => "Error",
            EventType::Info => "Info",
            EventType::Debug => "Debug",
        }
    }

    /// Index into a four-slot filter array, in [`EventType::ALL`] order.
    pub fn index(self) -> usize {
        match self {
            EventType::Critical => 0,
            EventType::Error => 1,
            EventType::Info => 2,
            EventType::Debug => 3,
        }
    }
}

/// One Event log row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventRecord {
    /// A running number, for selection (eviction does not renumber).
    pub n: u64,
    /// "Time" (unix seconds).
    pub ts: u64,
    /// "Type".
    pub kind: EventType,
    /// "Source": the tool that raised it ("Proxy", "Scanner", "Extensions",
    /// "Intruder", "Browser", "Sessions" or "Suite").
    pub source: &'static str,
    /// The scan task that raised it: its task id, 0 for a direct active
    /// scan, None when no scan task did (the Audit log's convention).
    pub task: Option<u64>,
    /// "Message".
    pub message: String,
}

#[derive(Default)]
pub struct EventLogRows {
    rows: VecDeque<EventRecord>,
    next: u64,
}

/// The Event log rows, oldest first.
pub fn event_log_rows(shared: &Shared) -> Vec<EventRecord> {
    let slot: EventLog = shared.tool_state.get_or_insert();
    slot.lock().rows.iter().cloned().collect()
}

/// Changes with every event, for a view kept between frames.
pub fn event_log_version(shared: &Shared) -> u64 {
    let slot: EventLog = shared.tool_state.get_or_insert();
    slot.lock().next
}

/// Record one event. A Scanner event with no task given, raised while a
/// scan runs, belongs to that scan (as its issues do).
pub(super) fn push_event(
    shared: &Shared,
    ts: u64,
    kind: EventType,
    source: &'static str,
    task: Option<u64>,
    message: &str,
) {
    let task = task.or_else(|| (source == "Scanner").then(|| shared.scan.owner()).flatten());
    let slot: EventLog = shared.tool_state.get_or_insert();
    let mut log = slot.lock();
    log.next += 1;
    let n = log.next;
    log.rows.push_back(EventRecord {
        n,
        ts,
        kind,
        source,
        task,
        message: message.to_string(),
    });
    while log.rows.len() > EVENT_LOG_MAX {
        // What is said of all traffic goes first: it would push every error
        // off the log.
        let routine = log.rows.iter().position(|r| r.kind == EventType::Debug);
        log.rows.remove(routine.unwrap_or(0));
    }
}

/// How long a line of [`Shared::log_seldom`] is not written again.
const SELDOM: std::time::Duration = std::time::Duration::from_secs(60);

crate::net::tool_slot!(
    /// When each line of [`Shared::log_seldom`] was last written.
    SeldomLines(Mutex<std::collections::HashMap<String, std::time::Instant>>)
);

impl Shared {
    /// What the proxy says of every exchange or connection: a Debug row,
    /// and no text line.
    pub(super) fn log_traffic(&self, msg: &str) {
        let ts = webprobe_support::util::now_secs();
        push_event(self, ts, EventType::Debug, "Proxy", None, msg);
        if !self
            .wakeup
            .traffic_unseen
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            self.wake();
        }
    }

    /// [`Shared::log`] at most once a minute for the same text: for what is
    /// said of every request, which would push everything else off the log.
    pub(crate) fn log_seldom(&self, msg: &str) {
        let slot: SeldomLines = self.tool_state.get_or_insert();
        {
            let mut lines = slot.lock();
            lines.retain(|_, at| at.elapsed() < SELDOM);
            if lines.contains_key(msg) {
                return;
            }
            lines.insert(msg.to_string(), std::time::Instant::now());
        }
        self.log(msg);
    }
}

/// The type of a plain log line: an Error when it reports a failure, Info
/// otherwise (the callers of `Shared::log` do not say).
pub fn classify_type(msg: &str) -> EventType {
    let l = msg.to_ascii_lowercase();
    let failed = [
        "fail",
        "error",
        "could not",
        "cannot",
        "refused",
        "not loaded",
        "not restored",
        "not sent",
        "incomplete",
        "invalid",
    ];
    if failed.iter().any(|w| l.contains(w)) {
        EventType::Error
    } else {
        EventType::Info
    }
}

/// The tool a plain log line comes from, by what it talks about.
pub fn classify_source(msg: &str) -> &'static str {
    let l = msg.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| l.contains(w));
    if has(&["extension", "montoya", "bapp"]) {
        "Extensions"
    } else if has(&[
        "scan",
        "bcheck",
        "audit",
        "host probe",
        "task ",
        "crawl",
        "dom analysis",
    ]) {
        "Scanner"
    } else if has(&["intruder"]) {
        "Intruder"
    } else if has(&["browser"]) {
        "Browser"
    } else if has(&["session rule", "macro"]) {
        "Sessions"
    } else if has(&[
        "proxy",
        "listener",
        "intercept",
        "websocket",
        "tls",
        "https",
        "http/2",
        "certificate",
        "upstream",
        "forwarded",
        "request fram",
    ]) {
        "Proxy"
    } else {
        "Suite"
    }
}

/// The tool a structured event comes from, by its code's first segment.
pub fn source_of_code(code: &str) -> &'static str {
    match code.split('.').next().unwrap_or("") {
        "scan" | "scanner" | "bcheck" | "crawl" | "audit" => "Scanner",
        "proxy" | "tls" | "http" | "ws" | "listener" | "intercept" => "Proxy",
        "ext" | "extension" | "extensions" | "montoya" => "Extensions",
        "intruder" => "Intruder",
        "browser" => "Browser",
        "session" | "sessions" => "Sessions",
        _ => "Suite",
    }
}

/// The type of a structured event's level (Burp has no warning type; a
/// warning reports something that did not work, an Error).
pub fn type_of_level(level: webprobe_support::diagnostics::Level) -> EventType {
    match level {
        webprobe_support::diagnostics::Level::Info => EventType::Info,
        webprobe_support::diagnostics::Level::Warn
        | webprobe_support::diagnostics::Level::Error => EventType::Error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_lines_get_a_type_and_a_source() {
        assert_eq!(
            classify_type("Proxy listener started on 127.0.0.1:9"),
            EventType::Info
        );
        assert_eq!(
            classify_type("Proxy listener bind failed on x"),
            EventType::Error
        );
        assert_eq!(classify_source("Proxy listener started on x"), "Proxy");
        assert_eq!(classify_source("Removed extension Foo"), "Extensions");
        assert_eq!(classify_source("Task 3 ended: 2 issue(s)"), "Scanner");
        assert_eq!(
            classify_source("Saved Intruder results not restored"),
            "Intruder"
        );
        assert_eq!(classify_source("Save user options: 3"), "Suite");
        assert_eq!(source_of_code("scan.audit_ranges_unmatched"), "Scanner");
        assert_eq!(source_of_code("project.saved"), "Suite");
    }

    #[test]
    fn traffic_does_not_push_an_error_off_the_log() {
        let shared = Shared::in_memory();
        shared.log("Proxy listener bind failed on x");
        for k in 0..EVENT_LOG_MAX + 5 {
            shared.log_traffic(&format!("Proxied GET a.test/{k} -> 200"));
        }
        shared.log("Task 3 ended: 2 issue(s)");
        let rows = event_log_rows(&shared);
        assert_eq!(rows.len(), EVENT_LOG_MAX);
        assert_eq!(rows[0].message, "Proxy listener bind failed on x");
        assert_eq!(rows[1].message, "Proxied GET a.test/7 -> 200");
        assert_eq!(rows[1].kind, EventType::Debug);
        assert_eq!(rows.last().unwrap().message, "Task 3 ended: 2 issue(s)");
        assert_eq!(shared.events.lock().len(), 2);
    }

    #[test]
    fn logged_events_carry_type_source_and_task_and_stay_bounded() {
        let shared = Shared::in_memory();
        shared.log("Proxy listener started on 127.0.0.1:9");
        shared.log_for_task(7, "Task 7 ended: 1 issue(s)");
        shared.event(
            webprobe_support::diagnostics::Level::Warn,
            "scan.audit_ranges_unmatched",
            "no insertion point overlaps",
            &[],
        );
        let rows = event_log_rows(&shared);
        assert_eq!(rows.len(), 3);
        assert_eq!(
            (rows[0].kind, rows[0].source, rows[0].task),
            (EventType::Info, "Proxy", None)
        );
        assert_eq!(rows[1].task, Some(7));
        assert_eq!(rows[1].source, "Scanner");
        assert_eq!(
            (rows[2].kind, rows[2].source),
            (EventType::Error, "Scanner")
        );
        // The text lines still get every event, once.
        assert_eq!(shared.events.lock().len(), 3);
        for k in 0..EVENT_LOG_MAX + 5 {
            shared.log(&format!("line {k}"));
        }
        let rows = event_log_rows(&shared);
        assert_eq!(rows.len(), EVENT_LOG_MAX);
        assert_eq!(
            rows.last().unwrap().message,
            format!("line {}", EVENT_LOG_MAX + 4)
        );
    }
}
