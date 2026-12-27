//! A single-page app's start page under every folder is attacked a few times,
//! not once per folder (#2257).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use crate::wsdl_tests::lab_serve;

const FOLDERS: [&str; 6] = ["", "/a", "/b", "/c", "/d", "/e"];

/// Scan a site whose six folders all ask for `io/?v=1`, and say which of the
/// six addresses had their parameter attacked. `unknown` is the status an
/// address the site does not have is answered with.
fn attacked(unknown: &'static str) -> BTreeSet<String> {
    crate::test_checks();
    webprobe_core::register_runtime();
    let shared = crate::net::Shared::in_memory();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let seen = Arc::new(Mutex::new(BTreeSet::new()));
    let log = seen.clone();
    let port = lab_serve(l, move |_, target, _| {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let known = path == "/" || FOLDERS.iter().any(|f| path == format!("{f}/io/"));
        if query.starts_with("v=") && query != "v=1" && known {
            log.lock().unwrap().insert(path.to_string());
        }
        let text = if path == "/" {
            (FOLDERS.iter())
                .map(|f| format!("<a href={f}/io/?v=1>x</a>"))
                .collect::<String>()
        } else {
            "<app-root>start page</app-root>".repeat(12)
        };
        let status = if known { "200 OK" } else { unknown };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.strategy = "fastest".into();
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_and_audit(&shared, &[format!("http://127.0.0.1:{port}/")], false);
    let seen = seen.lock().unwrap();
    seen.clone()
}

#[test]
fn folders_the_server_ignores_are_attacked_three_times() {
    let paths = attacked("200 OK");
    assert_eq!(paths.len(), 3, "{paths:?}");
}

#[test]
fn folders_the_server_tells_apart_are_all_attacked() {
    let paths = attacked("404 Not Found");
    assert_eq!(paths.len(), FOLDERS.len(), "{paths:?}");
}
