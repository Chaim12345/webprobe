//! What takes several actions to reach, at one address, is still reached.

use std::sync::{Arc, Mutex};

use crate::wsdl_tests::lab_serve;

/// What the browser asked a page drawn by `script` for.
fn crawl(script: &'static str) -> Vec<String> {
    crate::test_checks();
    webprobe_core::register_runtime();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = asked.clone();
    let port = lab_serve(l, move |_, path, _| {
        seen.lock().unwrap().push(path.to_string());
        let text = if path == "/" {
            format!("<div id=app></div><script>{script}</script>")
        } else {
            "ok".to_string()
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    // A loaded machine now and then has a browser that does not come up in time
    // (#2374). A page that was never asked for says nothing of the crawl.
    let mut events = Vec::new();
    for _ in 0..3 {
        let shared = crate::net::Shared::in_memory();
        let _ = crate::crawl::browser_crawl(&shared, &format!("http://127.0.0.1:{port}/"));
        let asked = asked.lock().unwrap();
        if !asked.is_empty() {
            return asked.clone();
        }
        events.extend(shared.events.lock().iter().map(|l| l.to_string()));
    }
    panic!("the browser did not ask for the page: {events:?}")
}

/// Each step's button is drawn by the one before it.
const WIZARD: &str = "const app = document.getElementById('app');\
    const step = (name, next) => { app.innerHTML = ''; const b = document.createElement('button'); \
    b.textContent = name; b.onclick = next; app.append(b); };\
    step('Start', () => step('Continue', () => step('Review', () => step('Finish', () => fetch('/api/deep')))));";

/// A menu whose entries each replace the whole view, the menu with it.
const MENUS: &str = "const app = document.getElementById('app');\
    const show = list => { app.innerHTML = ''; for (const [name, run] of list) { \
    const b = document.createElement('button'); b.textContent = name; b.onclick = run; app.append(b); } };\
    show([['Reports', () => show([['Monthly', () => fetch('/api/monthly')]])], \
          ['Settings', () => show([['Keys', () => fetch('/api/keys')]])]]);";

#[test]
fn a_wizard_is_walked_to_its_end_against_live_browser() {
    if webprobe_core::crawl::chromium_binary().is_none() {
        return;
    }
    let asked = crawl(WIZARD);
    assert!(asked.iter().any(|p| p == "/api/deep"), "{asked:?}");
}

#[test]
fn every_menu_entry_is_reached_after_another_replaced_the_view_against_live_browser() {
    if webprobe_core::crawl::chromium_binary().is_none() {
        return;
    }
    let asked = crawl(MENUS);
    assert!(asked.iter().any(|p| p == "/api/monthly"), "{asked:?}");
    assert!(asked.iter().any(|p| p == "/api/keys"), "{asked:?}");
}

/// The same button carries the visitor through, one step after another.
const NEXT: &str = "const app = document.getElementById('app');\
    const step = n => { app.innerHTML = '<p>Step ' + n + '</p>'; const b = document.createElement('button'); \
    b.textContent = 'Next'; b.onclick = () => n < 3 ? step(n + 1) : fetch('/api/done'); app.append(b); };\
    step(1);";

#[test]
fn a_button_that_stays_is_pressed_again_while_the_view_changes_against_live_browser() {
    if webprobe_core::crawl::chromium_binary().is_none() {
        return;
    }
    let asked = crawl(NEXT);
    assert!(asked.iter().any(|p| p == "/api/done"), "{asked:?}");
}

/// Going on from a destructive button would confirm what it asks about.
const DESTROY: &str = "const app = document.getElementById('app');\
    const button = (name, run) => { const b = document.createElement('button'); b.textContent = name; \
    b.onclick = run; app.append(b); };\
    button('Delete account', () => { app.innerHTML = '<p>Sure?</p>'; button('Yes', () => fetch('/api/wipe')); });\
    button('Options', () => { app.innerHTML = '<p>Options</p>'; button('Remove all', () => fetch('/api/clear')); \
    button('Show', () => fetch('/api/show')); });";

#[test]
fn nothing_destructive_is_confirmed_on_the_way_against_live_browser() {
    if webprobe_core::crawl::chromium_binary().is_none() {
        return;
    }
    let asked = crawl(DESTROY);
    assert!(asked.iter().any(|p| p == "/api/show"), "{asked:?}");
    assert!(
        !asked.iter().any(|p| p == "/api/wipe" || p == "/api/clear"),
        "{asked:?}"
    );
}
