//! A crawl records how far each place is from the start (#2259).

use crate::wsdl_tests::lab_serve;

#[test]
fn a_crawl_records_how_each_place_was_reached() {
    crate::test_checks();
    webprobe_core::register_runtime();
    let shared = crate::net::Shared::in_memory();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_, path, _| {
        let text = match path {
            "/" => "<a href=/list>list</a><form method=post action=/send><input name=q></form>",
            "/list" => "<a href=/item?id=1>item</a>",
            _ => "<p>an item</p>",
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.strategy = "fastest".into();
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    let start = format!("http://127.0.0.1:{port}");
    // An earlier crawl began further in: this one counts from its own start.
    crate::scan::crawl_only(&shared, &[format!("{start}/list")]);
    crate::scan::crawl_only(&shared, &[format!("{start}/")]);
    let place = |path: &str| crate::site_graph::place(&shared, "GET", &format!("{start}{path}"));
    let sent = crate::site_graph::place(&shared, "POST", &format!("{start}/send"));
    assert_eq!(sent.map(|p| p.depth), Some(1), "a submitted form");
    assert_eq!(place("/").map(|p| p.depth), Some(0));
    assert_eq!(place("/list").map(|p| p.depth), Some(1));
    let item = place("/item?id=2").expect("the item was reached");
    assert_eq!(item.depth, 2);
    assert_eq!(
        item.from.as_deref(),
        Some(format!("GET {start}/list").as_str())
    );
}
