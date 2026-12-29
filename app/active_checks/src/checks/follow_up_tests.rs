//! The follow-up pass over failed audit items audits several of them at once,
//! as the pass before it does.

use super::tests::lab_serve;
use std::collections::BTreeSet;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

const ITEMS: [&str; 3] = ["/a", "/b", "/c"];
const QUERY: &str = "?x=1&q=2";

/// What the server saw of the follow-up pass.
#[derive(Default)]
struct Seen {
    /// The item of each attack request, in the order they came.
    asked: Vec<String>,
    /// The items whose requests are not answered yet.
    open: Vec<String>,
    /// The most different items that had a request open at once.
    most: usize,
    /// A request waited in vain for one of another item: no more are held.
    gave_up: bool,
}

/// Audit [`ITEMS`] with a request limit of `limit` against a server that drops
/// every attack request until the follow-up pass, and then holds them until
/// two different items have one open. Checks that the one pass was enough.
fn follow_up_with(limit: usize) -> Seen {
    crate::test_checks();
    let shared = crate::net::Shared::in_memory();
    (shared.scan_cfg.concurrency).store(limit, std::sync::atomic::Ordering::SeqCst);
    let mut cfg = crate::scan_config::ScanConfig {
        audit_errors: crate::scan_config::AuditErrorHandling {
            skip_point_after: 1,
            fail_item_after: 1,
            follow_up_passes: 3,
            ..Default::default()
        },
        ..Default::default()
    };
    for (id, ..) in crate::scan::check_catalogue() {
        if id != "active.sql-injection-error" {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = cfg;

    let seen = Arc::new((Mutex::new(Seen::default()), Condvar::new()));
    let (server, events) = (Arc::clone(&seen), Arc::clone(&shared));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(listener, move |_, path, _| {
        let ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        let item = path.split('?').next().unwrap_or_default().to_string();
        if !ITEMS.contains(&item.as_str()) || path.ends_with(QUERY) {
            return ok.into();
        }
        if passes(&events).is_empty() {
            return String::new();
        }
        let (seen, changed) = &*server;
        let mut now = seen.lock().unwrap();
        now.asked.push(item.clone());
        now.open.push(item.clone());
        let different = now.open.iter().collect::<BTreeSet<_>>().len();
        now.most = now.most.max(different);
        changed.notify_all();
        let (mut now, waited) = changed
            .wait_timeout_while(now, Duration::from_secs(5), |s| s.most < 2 && !s.gave_up)
            .unwrap();
        now.gave_up |= waited.timed_out();
        let at = now.open.iter().position(|open| *open == item).unwrap();
        now.open.remove(at);
        ok.into()
    });
    let items = (1..).zip(ITEMS).map(|(id, path)| crate::net::HistEntry {
        id,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: format!("{path}{QUERY}"),
        req_raw: format!("GET {path}{QUERY} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .into_bytes()
            .into(),
        ..Default::default()
    });
    crate::scan::audit_requests(&shared, items.collect());

    // All failed in the first pass. One that failed again would get another
    // follow-up pass.
    let passes = passes(&shared);
    assert_eq!(passes.len(), 1, "{passes:?}");
    assert!(passes[0].contains("over 3 failed"), "{passes:?}");
    let seen = std::mem::take(&mut *seen.0.lock().unwrap());
    let retried: BTreeSet<&str> = seen.asked.iter().map(String::as_str).collect();
    assert_eq!(retried, BTreeSet::from(ITEMS), "each is audited again");
    seen
}

/// The log lines that announce a follow-up pass.
fn passes(shared: &crate::net::Shared) -> Vec<String> {
    let events = shared.events.lock();
    let lines = events.iter().filter(|l| l.contains("follow-up pass over"));
    lines.map(|l| l.to_string()).collect()
}

#[test]
fn a_follow_up_pass_audits_several_items_at_once() {
    // A limit of 12 gives four item workers.
    let seen = follow_up_with(12);
    assert!(seen.most >= 2, "one item at a time: {:?}", seen.asked);
}

#[test]
fn a_follow_up_pass_with_a_request_limit_of_one_takes_the_items_in_turn() {
    let seen = follow_up_with(1);
    assert_eq!(seen.most, 1);
    let mut turns = seen.asked.clone();
    turns.dedup();
    assert!(seen.asked.len() > turns.len(), "{:?}", seen.asked);
    assert_eq!(turns.len(), ITEMS.len(), "items mixed: {:?}", seen.asked);
}
