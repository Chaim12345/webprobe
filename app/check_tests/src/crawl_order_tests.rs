//! Within a depth the crawl fetches the kinds of page it has not seen before
//! the further copies of one it has.

use std::sync::{Arc, Mutex};

use crate::wsdl_tests::lab_serve;

#[test]
fn copies_of_a_page_are_fetched_after_the_other_pages() {
    webprobe_core::register_runtime();
    let shared = crate::net::Shared::in_memory();
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = asked.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_, target, _| {
        seen.lock().unwrap().push(target.to_string());
        let text = if target == "/" {
            "<a href=/a/item?id=1>1</a><a href=/b/item?id=2>2</a><a href=/c/item?id=3>3</a>\
             <a href=/about>a</a><a href=/contact>c</a>"
        } else {
            "page"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.strategy = "fastest".into();
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_only(&shared, &[format!("http://127.0.0.1:{port}/")]);
    let asked = asked.lock().unwrap().clone();
    let at = |target: &str| {
        (asked.iter().position(|a| a == target))
            .unwrap_or_else(|| panic!("{target} was not asked for: {asked:?}"))
    };
    let copies = [at("/b/item?id=2"), at("/c/item?id=3")];
    let others = [at("/a/item?id=1"), at("/about"), at("/contact")];
    assert!(others.iter().max() < copies.iter().min(), "{asked:?}");
}
