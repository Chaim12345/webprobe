//! A crawl that finds an API definition audits what it describes. Above the
//! engine: the reader of definitions is.

use std::sync::Arc;
use webprobe_core::sync::Mutex;

use crate::wsdl_tests::lab_serve;

/// The home page links to nothing. `/swagger.json` describes operations; the
/// `name` of POST /v1/items is put into a query (an odd number of quotes is a
/// MySQL error).
fn lab() -> (u16, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |method, path, raw| {
        log.lock().push(format!("{method} {path}"));
        let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        let (status, kind, text) = match (method, path) {
            ("GET", "/") => ("200 OK", "text/html", "<html><body>hello</body></html>"),
            ("GET", "/swagger.json") => (
                "200 OK",
                "application/json",
                r##"{"swagger":"2.0","info":{"title":"t","version":"1"},"basePath":"/v1",
"consumes":["application/json"],"paths":{
"/items":{"post":{"parameters":[{"in":"body","name":"b","schema":{"$ref":"#/definitions/Item"}}]}},
"/form":{"get":{}},
"/items/{id}":{"parameters":[{"in":"path","name":"id","type":"integer"}],"delete":{},"get":{},"put":{}}},
"definitions":{"Item":{"type":"object","properties":{"name":{"type":"string"}}}}}"##,
            ),
            ("POST", "/v1/items") if body.matches('\'').count() % 2 == 1 => (
                "500 Internal Server Error",
                "application/json",
                r#"{"error":"You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''' at line 1"}"#,
            ),
            ("POST", "/v1/items") => ("200 OK", "application/json", r#"{"ok":true}"#),
            // Known from the definition alone, as is what it leads to.
            ("GET", "/v1/form") => (
                "200 OK",
                "text/html",
                "<a href=/more>more</a><form method=post action=/save><input name=note></form>\
                 <form method=post action=/v1/items><input name=name></form>\
                 <form method=post action=http://other.invalid/save><input name=note></form>",
            ),
            ("GET", "/more") => (
                "200 OK",
                "text/html",
                "<form action=/find><input name=q></form><form method=post action=/admin/reset></form>",
            ),
            ("POST", "/save") if body.starts_with("note=") => {
                ("200 OK", "text/html", "<a href=/saved>saved</a>")
            }
            ("GET", p) if p.starts_with("/v1/items/") => ("200 OK", "application/json", "{}"),
            _ => ("404 Not Found", "text/plain", "no"),
        };
        // As a server sends what it writes piece by piece.
        if path == "/swagger.json" {
            let (first, rest) = text.split_at(100);
            return format!(
                "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{first}\r\n{:x}\r\n{rest}\r\n0\r\n\r\n",
                first.len(),
                rest.len()
            );
        }
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    (port, seen)
}

/// Crawl and audit the lab for SQL errors only, with these settings.
fn scan(api_definitions: bool, write_methods: bool) -> (Vec<String>, Vec<String>) {
    crate::test_checks();
    webprobe_core::register_runtime();
    let (port, seen) = lab();
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if id != "active.sql-injection-error" {
            cfg.disabled_checks.insert(id.into());
        }
    }
    cfg.crawl.strategy = "fastest".into();
    cfg.crawl.api_definitions = api_definitions;
    cfg.write_methods = write_methods;
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_and_audit(&shared, &[format!("http://127.0.0.1:{port}/")], false);
    let issues = shared.issues.lock();
    let found = issues.iter().map(|i| format!("{} {}", i.name, i.path));
    let found = found.collect();
    let seen = seen.lock().clone();
    (found, seen)
}

#[test]
fn a_crawl_audits_the_operations_of_a_definition_it_finds() {
    let (found, seen) = scan(true, false);
    assert!(
        found.contains(&"SQL injection /v1/items".to_string()),
        "{found:?}"
    );
    assert!(
        seen.iter().any(|r| r.starts_with("GET /v1/items/")),
        "{seen:?}"
    );
    assert!(
        !(seen.iter()).any(|r| r.starts_with("DELETE") || r.starts_with("PUT")),
        "a scan changes nothing unless told to: {seen:?}"
    );
    // The crawl asks for it once. The audit, which starts after the
    // operations were requested, can ask again.
    let operations = seen.iter().position(|r| r == "POST /v1/items");
    let asked = |r: &&String| *r == "GET /swagger.json";
    let before = seen[..operations.unwrap()].iter().filter(asked).count();
    assert_eq!(before, 1, "{seen:?}");
}

/// With the setting on they are sent, DELETE after what needs the item.
#[test]
fn put_and_delete_operations_are_sent_when_asked_for() {
    let (_, seen) = scan(true, true);
    let first = |method: &str| seen.iter().position(|r| r.starts_with(method));
    let (put, delete) = (first("PUT /v1/items/"), first("DELETE /v1/items/"));
    assert!(put.is_some() && put < delete, "{seen:?}");
    assert!(first("GET /v1/items/") < delete, "{seen:?}");
}

#[test]
fn a_definition_is_left_alone_when_the_setting_is_off() {
    let (found, seen) = scan(false, false);
    assert!(found.is_empty(), "{found:?}");
    assert!(
        !seen
            .iter()
            .any(|r| r.contains("swagger") || r.contains("/v1/")),
        "{seen:?}"
    );
}

/// #2206: the links and forms of a page that only the definition names.
#[test]
fn pages_of_a_definition_are_crawled_on() {
    let (_, seen) = scan(true, false);
    for request in [
        "GET /more",
        "GET /find?q=",
        "POST /save",
        "GET /saved",
        "POST /admin/reset",
    ] {
        assert!(
            seen.iter().any(|r| r.starts_with(request)),
            "{request}: {seen:?}"
        );
    }
}
