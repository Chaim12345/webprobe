// Tests of `net::intercept_all_tests` that run real checks, and the helpers they use.

use crate::checks::*;
use webprobe_engine_base::net::*;

/// A response the rules select is held in the Intercept queue; Forward
/// with an edit delivers the edited response to the client.
/// Review finding 10: with a scope rule, in-scope traffic is still
/// passively audited (the scope check used a URL without its scheme).
#[test]
fn passive_audit_runs_for_in_scope_traffic() {
    crate::test_checks();
    // The proxy reaches the scanner through the registered hooks (issue
    // #38); the app does this at startup, tests do it here (the OnceLock
    // makes repeat calls no-ops).
    crate::scan::register_scan_hooks();
    let shared = Shared::in_memory();
    shared.scan_cfg.enabled.store(true, Ordering::SeqCst);
    shared.scope.lock().push(ScopeRule {
        enabled: true,
        include: true,
        pattern: "http://app.test".into(),
        is_regex: false,
    });
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=abc; Path=/\r\n\r\n<html></html>".to_vec();
    record(
        &shared,
        b"GET http://app.test/login HTTP/1.1\r\nHost: app.test\r\n\r\n",
        Some(resp.clone()),
        None,
        80,
        false,
        8080,
        false,
        &Default::default(),
        Default::default(),
    );
    let n = shared.issues.lock().len();
    assert!(n > 0, "in-scope response audited");
    record(
        &shared,
        b"GET http://other.test/login HTTP/1.1\r\nHost: other.test\r\n\r\n",
        Some(resp),
        None,
        80,
        false,
        8080,
        false,
        &Default::default(),
        Default::default(),
    );
    assert!(
        shared
            .issues
            .lock()
            .iter()
            .all(|i| !i.host.contains("other.test")),
        "out-of-scope response not audited"
    );
}

/// The live audit takes what came in while task execution was paused once it
/// runs again, in order, and only what it had not been switched off for.
#[test]
fn the_live_audit_catches_up_after_a_pause() {
    use webprobe_engine_base::tasks::{
        fence_for_project_switch, set_task_execution_paused as pause,
    };
    crate::test_checks();
    crate::scan::register_scan_hooks();
    let shared = Shared::in_memory();
    let proxied = |path: &str| {
        let answer = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<form action=/login method=post><input type=password name=p></form>";
        record(
            &shared,
            format!("GET http://site.test{path} HTTP/1.1\r\nHost: site.test\r\n\r\n").as_bytes(),
            Some(answer.into()),
            None,
            80,
            false,
            8080,
            false,
            &Default::default(),
            Default::default(),
        )
    };
    let found = |path: &str| shared.issues.lock().iter().any(|i| i.path == path);
    pause(&shared, true);
    let gone = proxied("/gone");
    proxied("/one");
    let state = live_audit(&shared);
    assert_eq!((state.held_for_audit(), found("/one")), (2, false));
    assert!(
        state.wait_idle(std::time::Duration::ZERO),
        "a save does not wait for it"
    );
    shared.history.remove_where(|row| row.id == gone);
    pause(&shared, false);
    assert_eq!(state.held_for_audit(), 0);
    assert!(found("/one") && !found("/gone"));

    // The live audit's own switch is not the pause: it stays off.
    shared.scan_cfg.enabled.store(false, Ordering::SeqCst);
    pause(&shared, true);
    proxied("/off");
    pause(&shared, false);
    assert!(!shared.scan_cfg.enabled.load(Ordering::SeqCst) && !found("/off"));

    // Another project does not get this one's items.
    shared.scan_cfg.enabled.store(true, Ordering::SeqCst);
    pause(&shared, true);
    proxied("/old-project");
    fence_for_project_switch(&shared, std::time::Duration::ZERO);
    pause(&shared, false);
    assert!(!found("/old-project"));
}
