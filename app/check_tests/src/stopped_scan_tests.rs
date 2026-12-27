//! A run cut off during its crawl still reports what its pages show.

use std::sync::atomic::Ordering;

use crate::wsdl_tests::lab_serve;

#[test]
fn a_scan_stopped_during_the_crawl_checks_the_pages_it_has_passively() {
    crate::test_checks();
    webprobe_core::register_runtime();
    let shared = crate::net::Shared::in_memory();
    let stopped = shared.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_, path, _| {
        // The user stops the scan as the crawl goes on to the second page.
        if path == "/next" {
            stopped
                .scan
                .default_run()
                .stop
                .store(true, Ordering::SeqCst);
        }
        let text = "<form action=/in method=post><input type=password name=p></form>\
                    <a href=/next>next</a>";
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.strategy = "faster".into();
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_and_audit(&shared, &[format!("http://127.0.0.1:{port}/")], false);
    let issues = shared.issues.lock();
    assert!(
        issues.iter().any(|i| i.name.contains("password")),
        "{:?}",
        issues.iter().map(|i| i.name.clone()).collect::<Vec<_>>()
    );
}
