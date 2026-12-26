//! The DOM checks open the hash routes a crawl saw (#2222).

use crate::wsdl_tests::lab_serve;

/// A single-page application: one route writes its parameter as markup, one
/// writes one that no link gives, one writes text and one encodes first.
const APP: &str = "<a href='#/search?q=a'>search</a><a href='#/profile'>profile</a>\
    <a href='#/safe?q=a'>safe</a><a href='#/encoded?q=a'>encoded</a><div id=out></div>\
    <script>function show(){const [r,q]=location.hash.slice(1).split('?');\
    const p=new URLSearchParams(q);const out=document.getElementById('out');\
    if(r==='/search')out.innerHTML=p.get('q');\
    else if(r==='/profile'&&p.get('id'))out.insertAdjacentHTML('beforeend',p.get('id'));\
    else if(r==='/safe')out.textContent=p.get('q');\
    else if(r==='/encoded'){const d=document.createElement('i');d.textContent=p.get('q');\
    out.innerHTML=d.innerHTML;}}addEventListener('hashchange',show);show();</script>";

#[test]
fn hash_routes_are_probed_against_live_browser() {
    if webprobe_core::crawl::chromium_binary().is_none() {
        return;
    }
    crate::test_checks();
    webprobe_core::register_runtime();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_, path, _| {
        let (status, text) = if path.split('?').next() == Some("/") {
            ("200 OK", APP)
        } else {
            ("404 Not Found", "")
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    crate::scan::crawl_and_audit(&shared, &[format!("http://127.0.0.1:{port}/")], false);
    let found: Vec<String> = shared
        .issues
        .lock()
        .iter()
        .filter(|i| i.name.contains("DOM-based"))
        .map(|i| format!("{}: {}", i.name, i.detail))
        .collect();
    let has = |route: &str| found.iter().any(|i| i.contains(route));
    assert!(has("#/search?q="), "{found:#?}");
    assert!(has("#/profile?"), "{found:#?}");
    assert!(!has("#/safe?"), "{found:#?}");
    assert!(!has("#/encoded?"), "{found:#?}");
}
