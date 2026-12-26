//! A list of records that answer alike costs the browser crawl a few page
//! loads, not one for each.

use std::sync::{Arc, Mutex};

use crate::wsdl_tests::lab_serve;

#[test]
fn the_crawl_stops_following_records_that_answer_alike() {
    if webprobe_core::crawl::chromium_binary().is_none() {
        return;
    }
    crate::test_checks();
    webprobe_core::register_runtime();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = asked.clone();
    let port = lab_serve(l, move |_, path, _| {
        seen.lock().unwrap().push(path.to_string());
        let text = if path == "/" {
            let items: String = (1..=30)
                .map(|n| format!("<a href='/item/{n}'>item {n}</a>"))
                .collect();
            format!("<h1>shop</h1>{items}<a href='/about'>about</a>")
        } else if let Some(n) = path.strip_prefix("/item/") {
            format!("<h1>item {n}</h1><p>price {n}0</p><a href='/'>back</a>")
        } else {
            "<h2>about</h2><form method=get action=/q><input name=s></form>".to_string()
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let _ = crate::crawl::browser_crawl(&shared, &format!("http://127.0.0.1:{port}/"));
    let asked = asked.lock().unwrap();
    let items: std::collections::BTreeSet<&String> =
        asked.iter().filter(|p| p.starts_with("/item/")).collect();
    assert!(!items.is_empty(), "{asked:?}");
    assert!(items.len() <= 3, "{} item pages loaded", items.len());
    assert!(asked.iter().any(|p| p == "/about"), "{asked:?}");
}

#[test]
fn the_crawl_looks_into_another_list_before_the_third_of_one() {
    if webprobe_core::crawl::chromium_binary().is_none() {
        return;
    }
    crate::test_checks();
    webprobe_core::register_runtime();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = asked.clone();
    let port = lab_serve(l, move |_, path, _| {
        seen.lock().unwrap().push(path.to_string());
        let text = if path == "/" {
            ["/news/alpha", "/news/beta", "/news/gamma", "/help/start"]
                .iter()
                .map(|p| format!("<a href='{p}'>{p}</a>"))
                .collect()
        } else {
            format!("<h1>{path}</h1>")
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let _ = crate::crawl::browser_crawl(&shared, &format!("http://127.0.0.1:{port}/"));
    let asked = asked.lock().unwrap();
    let first = |p: &str| asked.iter().position(|a| a == p);
    let (help, gamma) = (first("/help/start"), first("/news/gamma"));
    assert!(help.is_some() && help < gamma, "{asked:?}");
}

#[test]
fn records_whose_markup_differs_are_still_one_view() {
    if webprobe_core::crawl::chromium_binary().is_none() {
        return;
    }
    crate::test_checks();
    webprobe_core::register_runtime();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = asked.clone();
    let port = lab_serve(l, move |_, path, _| {
        seen.lock().unwrap().push(path.to_string());
        let text = if path == "/" {
            (1..=30)
                .map(|n| format!("<a href='/item/{n}'>item {n}</a>"))
                .collect::<String>()
        } else if let Some(n) = path.strip_prefix("/item/") {
            format!(
                "<a href='/'>home</a><a href='/help'>help</a><div class='sku-{n}'><p>price</p></div>"
            )
        } else {
            "<h1>help</h1>".to_string()
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let _ = crate::crawl::browser_crawl(&shared, &format!("http://127.0.0.1:{port}/"));
    let asked = asked.lock().unwrap();
    let items: std::collections::BTreeSet<&String> =
        asked.iter().filter(|p| p.starts_with("/item/")).collect();
    assert!(items.len() <= 3, "{} item pages loaded", items.len());
}
