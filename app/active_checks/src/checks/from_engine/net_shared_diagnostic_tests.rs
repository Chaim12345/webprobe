// Tests of `net::shared::diagnostic_tests` that run real checks, and the helpers they use.

use webprobe_engine_base::net::*;

#[test]
fn scanner_rejection_does_not_log_request_or_cookie() {
    crate::test_checks();
    let shared = Shared::in_memory();
    crate::scan::start_active_scan(
        shared.clone(),
        HistEntry {
            req_raw: b"GET /?token=secret-query HTTP/1.1\r\nCookie: secret-cookie\r\n\r\n"
                .to_vec()
                .into(),
            ..Default::default()
        },
        &[],
        &[],
    );
    let events = shared.events.lock().join("\n");
    assert!(events.contains("scan.missing_host"));
    assert!(!events.contains("secret"));
    assert!(!events.contains("Cookie"));
}
