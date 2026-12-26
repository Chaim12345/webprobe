//! Every submit button of a form is used, but for those that destroy
//! something, and what is filled in keeps to the limits the page states.

use std::sync::{Arc, Mutex};

use crate::wsdl_tests::lab_serve;

#[test]
fn each_further_button_is_sent_and_values_keep_to_their_limits() {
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
            "<form action=/q method=get><input name=qty type=number min=1 max=10>\
             <input name=code maxlength=4><input name=day type=date>\
             <button name=do value=preview>Preview</button>\
             <button name=do value=save>Save</button>\
             <button name=do value=erase>Delete</button></form>"
        } else {
            "<h1>done</h1>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let _ = crate::crawl::browser_crawl(&shared, &format!("http://127.0.0.1:{port}/"));
    let asked = asked.lock().unwrap();
    let sent = |with: &str| {
        asked
            .iter()
            .any(|p| p.starts_with("/q?") && p.contains(with))
    };
    assert!(sent("do=preview"), "{asked:?}");
    assert!(sent("do=save"), "{asked:?}");
    assert!(!sent("do=erase"), "{asked:?}");
    assert!(sent("qty=10"), "{asked:?}");
    assert!(sent("day=1965-03-06"), "{asked:?}");
    let code = asked
        .iter()
        .filter_map(|p| p.split_once("code=").map(|c| c.1))
        .map(|c| c.split('&').next().unwrap_or(c).len())
        .max();
    assert_eq!(code, Some(4), "{asked:?}");
}
