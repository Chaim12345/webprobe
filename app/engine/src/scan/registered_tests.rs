// This crate cannot depend on the crates that hold the checks, so its unit
// tests run in a program where none is registered: what the guards are for.

use std::sync::atomic::Ordering;

use super::*;

const NOT_REGISTERED: &str = "no scan checks are registered";

fn entry() -> HistEntry {
    HistEntry {
        id: 1,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port: 9,
        path: "/?a=1".into(),
        req_raw: b"GET /?a=1 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n"
            .to_vec()
            .into(),
        resp_raw: Some(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                .to_vec()
                .into(),
        ),
        ..Default::default()
    }
}

#[test]
fn an_audit_with_no_checks_registered_fails_with_an_error() {
    let shared = Shared::in_memory();
    assert!(!checks_registered());
    start_active_scan(shared.clone(), entry(), &[], &[]);
    audit_requests(&shared, vec![entry()]);
    crawl_and_audit(&shared, &["http://127.0.0.1:9/".to_string()], false);
    let errors: Vec<_> = crate::net::event_log_rows(&shared)
        .into_iter()
        .filter(|r| r.message.contains(NOT_REGISTERED))
        .collect();
    assert_eq!(errors.len(), 3, "one error for each audit refused");
    let run = shared.scan.run();
    assert!(run.item_failed.load(Ordering::SeqCst));
    assert_eq!(run.errors.load(Ordering::SeqCst), 3);
    assert!(!run.is_busy());
    assert!(shared.issues.lock().is_empty());
}

#[test]
#[should_panic(expected = "no scan checks are registered")]
fn a_passive_audit_with_no_checks_registered_does_not_report_no_issues() {
    let _ = passive_check(&entry());
}

#[test]
#[should_panic(expected = "no scan checks are registered")]
fn the_check_list_with_no_checks_registered_is_not_an_empty_one() {
    let _ = check_catalogue();
}
