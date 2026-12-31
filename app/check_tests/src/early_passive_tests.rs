//! The passive checks look at pages while the crawl goes on (#2468).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::wsdl_tests::lab_serve;

/// The issue the start page has.
const ISSUE: &str = "Private IP addresses disclosed";

/// Crawl and audit a site whose start page shows a private address and links
/// to `/last`, which answers once the issue is listed or `patience` is over.
/// Whether it was listed by then, and all the issues found, with their paths.
fn scan(parallel: bool, patience: Duration) -> (bool, Vec<String>) {
    crate::test_checks();
    webprobe_core::register_runtime();
    let shared = crate::net::Shared::in_memory();
    let in_time = Arc::new(AtomicBool::new(false));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (of_site, seen) = (shared.clone(), in_time.clone());
    let asked = AtomicBool::new(false);
    let port = lab_serve(l, move |_, target, _| {
        if target == "/last" && !asked.swap(true, Ordering::SeqCst) {
            let until = Instant::now() + patience;
            let listed = || of_site.issues.lock().iter().any(|i| i.name == ISSUE);
            while !listed() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(20));
            }
            seen.store(listed(), Ordering::SeqCst);
        }
        let text = match target {
            "/" => "<p>Served by 10.20.30.40</p><a href=/last>last</a><a href=/js>js</a>",
            "/js" => "<p>10.20.30.41</p><script>var a = 1;</script>",
            _ => "<p>a page</p>",
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.strategy = "fastest".into();
    cfg.audit_optimization.parallel_crawl_and_audit = parallel;
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_and_audit(&shared, &[format!("http://127.0.0.1:{port}/")], false);
    let mut found: Vec<String> = (shared.issues.lock().iter())
        .map(|i| format!("{} {}", i.name, i.path))
        .collect();
    found.sort();
    (in_time.load(Ordering::SeqCst), found)
}

#[test]
fn a_page_is_checked_before_the_crawl_ends_and_the_findings_are_the_same() {
    let (in_time, beside) = scan(true, Duration::from_secs(20));
    assert!(in_time, "{beside:?}");
    let (in_time, after) = scan(false, Duration::from_millis(500));
    assert!(!in_time, "{after:?}");
    assert_eq!(beside, after);
    assert!(
        after.iter().filter(|i| i.starts_with(ISSUE)).count() >= 2,
        "{after:?}"
    );
}
