//! Every submit button of a form is used, but for those that destroy
//! something, and what is filled in keeps to the limits the page states.

use std::sync::{Arc, Mutex};

use crate::wsdl_tests::lab_serve;

/// A lab with one form; what was asked for, after `crawl` has been at it.
fn asked_of_the_form(crawl: impl Fn(&Arc<crate::net::Shared>, String)) -> Vec<String> {
    crate::test_checks();
    webprobe_core::register_runtime();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = asked.clone();
    let port = lab_serve(l, move |_, path, _| {
        seen.lock().unwrap().push(path.to_string());
        // Some engines do not report `type` for a button that names none; the
        // script makes every browser one of them.
        let text = if path == "/" {
            "<script>Object.defineProperty(HTMLButtonElement.prototype, 'type', {get: () => undefined})</script>\
             <form action=/q method=get><input name=qty type=number min=1 max=10>\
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
    crawl(&shared, format!("http://127.0.0.1:{port}/"));
    let asked = asked.lock().unwrap();
    asked.clone()
}

fn each_button_and_limit(asked: &[String]) {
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

#[test]
fn each_further_button_is_sent_and_values_keep_to_their_limits() {
    if webprobe_core::crawl::chromium_binary().is_none() {
        return;
    }
    each_button_and_limit(&asked_of_the_form(|shared, url| {
        let _ = crate::crawl::browser_crawl(shared, &url);
    }));
}

#[test]
fn the_crawl_without_a_browser_does_the_same() {
    each_button_and_limit(&asked_of_the_form(|shared, url| {
        let mut cfg = crate::scan_config::ScanConfig::default();
        cfg.crawl.strategy = "fastest".into();
        *crate::scan_config::shared_config(shared).lock() = cfg;
        crate::scan::crawl_only(shared, &[url]);
    }));
}

#[test]
fn a_file_field_is_sent_a_file_of_a_kind_the_field_accepts() {
    crate::test_checks();
    webprobe_core::register_runtime();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let sent: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = sent.clone();
    let port = lab_serve(l, move |method, _, raw| {
        if method == "POST" {
            seen.lock().unwrap().push(raw.to_string());
        }
        let text = "<form action=/up method=post enctype=multipart/form-data>\
            <input type=file name=doc accept='.pdf,application/msword'>\
            <input type=file name=pic><button>Send</button></form>";
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.strategy = "fastest".into();
    // Its requests for a GraphQL API are posts too.
    cfg.crawl.api_definitions = false;
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_only(&shared, &[format!("http://127.0.0.1:{port}/")]);
    let sent = sent.lock().unwrap();
    let body = sent.first().cloned().unwrap_or_default();
    assert!(
        body.contains("name=\"doc\"; filename=\"upload.pdf\""),
        "{sent:?}"
    );
    assert!(
        body.contains("Content-Type: application/pdf\r\n\r\n%PDF-"),
        "{sent:?}"
    );
    assert!(
        body.contains("name=\"pic\"; filename=\"upload.gif\""),
        "{sent:?}"
    );
    assert!(body.contains("GIF89a"), "{sent:?}");
}

#[test]
fn a_page_that_uploads_by_script_is_given_a_file_against_live_browser() {
    if webprobe_core::crawl::chromium_binary().is_none() {
        return;
    }
    crate::test_checks();
    webprobe_core::register_runtime();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let sent: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = sent.clone();
    let port = lab_serve(l, move |method, _, raw| {
        if method == "POST" {
            seen.lock().unwrap().push(raw.to_string());
        }
        let text = "<form action=/up method=post enctype=multipart/form-data>\
            <input type=file name=doc accept=.pdf><button>Send</button></form>\
            <script>document.forms[0].onsubmit = e => { e.preventDefault(); \
            const d = new FormData(); \
            d.append('doc', document.querySelector('input').files[0]); fetch('/up', {method: 'POST', body: d}); };</script>";
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let _ = crate::crawl::browser_crawl(&shared, &format!("http://127.0.0.1:{port}/"));
    let sent = sent.lock().unwrap();
    assert!(
        sent.iter()
            .any(|b| b.contains("filename=\"upload.pdf\"") && b.contains("%PDF-")),
        "{sent:?}"
    );
}

/// What a crawl with `engine` or `strategy` that submits no forms asks for: the
/// page has a form, a button whose script submits it, and a link.
fn asked_without_forms(engine: &str, strategy: &str) -> Vec<String> {
    crate::test_checks();
    webprobe_core::register_runtime();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = asked.clone();
    let port = lab_serve(l, move |method, path, _| {
        seen.lock().unwrap().push(format!("{method} {path}"));
        let text = if path == "/" {
            "<form action=/order method=post><input name=what><button>Order</button></form>\
             <button type=button onclick='document.forms[0].submit()'>Order now</button>\
             <button type=button onclick='document.forms[0].requestSubmit()'>Order too</button>\
             <button type=button onclick='fetch(\"/clicked\")'>More</button><a href=/next>next</a>"
        } else {
            "<h1>done</h1>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.engine = engine.into();
    cfg.crawl.strategy = strategy.into();
    cfg.crawl.api_definitions = false;
    cfg.crawl.submit_forms = false;
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_only(&shared, &[format!("http://127.0.0.1:{port}/")]);
    let asked = asked.lock().unwrap();
    asked.clone()
}

#[test]
fn no_form_is_submitted_when_that_is_off() {
    let asked = asked_without_forms("", "fastest");
    assert!(asked.iter().any(|a| a == "GET /next"), "{asked:?}");
    assert!(!asked.iter().any(|a| a.contains("POST")), "{asked:?}");
}

#[test]
fn no_click_submits_a_form_when_that_is_off_against_live_browser() {
    if webprobe_core::crawl::chromium_binary().is_none() {
        return;
    }
    let asked = asked_without_forms("Chromium", "normal");
    assert!(asked.iter().any(|a| a == "GET /next"), "{asked:?}");
    assert!(asked.iter().any(|a| a == "GET /clicked"), "{asked:?}");
    assert!(!asked.iter().any(|a| a.contains("POST")), "{asked:?}");
}

/// The User-Agent of each request a crawl made with one set, and what a script
/// on the page sees.
fn agents_with(engine: &str, strategy: &str) -> Vec<String> {
    crate::test_checks();
    webprobe_core::register_runtime();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let agents: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = agents.clone();
    let port = lab_serve(l, move |_, path, raw| {
        let agent = raw.lines().find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("user-agent")
                .then(|| value.trim())
        });
        let mut seen = seen.lock().unwrap();
        seen.push(agent.unwrap_or("none").to_string());
        if let Some(name) = path.strip_prefix("/seen/") {
            seen.push(format!("script: {name}"));
        }
        let text = if path == "/" {
            "<form action=/order method=post><input name=what><button>Order</button></form>\
             <a href=/next>next</a><script>fetch('/seen/' + navigator.userAgent)</script>"
        } else {
            "<h1>done</h1>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.engine = engine.into();
    cfg.crawl.strategy = strategy.into();
    // The line break must not make a header of its own.
    cfg.crawl.user_agent = "Acme\r\n-test".into();
    // The page's script names an address too; only its own requests count.
    cfg.crawl.hidden_links = 0;
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_only(&shared, &[format!("http://127.0.0.1:{port}/")]);
    let agents = agents.lock().unwrap();
    agents.clone()
}

#[test]
fn a_set_user_agent_is_sent_with_every_request() {
    let agents = agents_with("", "fastest");
    assert!(agents.len() > 2, "{agents:?}");
    assert!(agents.iter().all(|a| a == "Acme-test"), "{agents:?}");
}

#[test]
fn a_set_user_agent_is_the_browsers_too_against_live_browser() {
    if webprobe_core::crawl::chromium_binary().is_none() {
        return;
    }
    let agents = agents_with("Chromium", "normal");
    assert!(
        agents.iter().any(|a| a == "script: Acme-test"),
        "{agents:?}"
    );
    assert!(
        agents.iter().all(|a| a.ends_with("Acme-test")),
        "{agents:?}"
    );
}

/// What a click in the test page asks for, with POINTERS as `pointer`.
fn clicked(engine: &str, pointer: bool) -> Vec<String> {
    crate::test_checks();
    webprobe_core::register_runtime();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = asked.clone();
    let port = lab_serve(l, move |_, path, _| {
        seen.lock().unwrap().push(path.to_string());
        let text = "<div id=a>Orders</div><div id=b>Reports</div><a id=c href='#'>Menu</a>\
            <div id=d>Delete all</div><ul id=e><li class=r>One</li><li class=r>Two</li>\
            <li class=r>Three</li></ul><span id=f style='cursor:pointer'>Help</span>\
            <button type=button id=g>Plain</button><script>\
            const at = i => document.getElementById(i), ask = p => () => fetch('/' + p);\
            at('a').addEventListener('click', ask('listener'));\
            at('b').onclick = ask('property');\
            at('c').addEventListener('click', ask('idle-link'));\
            at('d').addEventListener('click', ask('destroys'));\
            document.querySelectorAll('li').forEach((e, i) => e.addEventListener('click', ask('row' + i)));\
            document.addEventListener('click', e => { if (e.target.id === 'f') ask('pointer')(); });\
            at('g').addEventListener('click', ask('button'));</script>";
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.engine = engine.into();
    cfg.crawl.pointer_elements = pointer;
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    let _ = crate::crawl::browser_crawl(&shared, &format!("http://127.0.0.1:{port}/"));
    let mut asked = asked.lock().unwrap().clone();
    asked.retain(|p| !matches!(p.as_str(), "/" | "/favicon.ico"));
    asked.sort();
    asked.dedup();
    asked
}

#[test]
fn what_a_script_listens_for_a_click_on_is_clicked_against_live_browser() {
    if webprobe_core::crawl::chromium_binary().is_none() {
        return;
    }
    // Two rows of the list tell what a row does, and what destroys is left.
    let listened = [
        "/button",
        "/idle-link",
        "/listener",
        "/property",
        "/row0",
        "/row1",
    ];
    assert_eq!(clicked("Chromium", false), listened);
    let shown = clicked("Chromium", true);
    assert!(shown.iter().any(|p| p == "/pointer"), "{shown:?}");
}

/// What a crawl of a page with a login form and a search form is sent.
fn asked_of_login(engine: &str, strategy: &str, login_failures: bool) -> Vec<String> {
    crate::test_checks();
    webprobe_core::register_runtime();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = asked.clone();
    let port = lab_serve(l, move |method, path, _| {
        seen.lock().unwrap().push(format!("{method} {path}"));
        let text = "<form action=/enter method=post><input name=user><input type=password name=pw>\
            <button>Go</button></form><form action=/find method=post><input name=what>\
            <button>Find</button></form><form action=/register method=post><input name=user>\
            <input type=password name=pw><button>Join</button></form>";
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.engine = engine.into();
    cfg.crawl.strategy = strategy.into();
    cfg.crawl.api_definitions = false;
    cfg.crawl.self_register = false;
    cfg.crawl.login_failures = login_failures;
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_only(&shared, &[format!("http://127.0.0.1:{port}/")]);
    let asked = asked.lock().unwrap();
    asked.clone()
}

fn login_forms_are_left_when_told(engine: &str, strategy: &str) {
    let has = |asked: &[String], what: &str| asked.iter().any(|a| a == what);
    let asked = asked_of_login(engine, strategy, true);
    assert!(has(&asked, "POST /enter"), "{asked:?}");
    let asked = asked_of_login(engine, strategy, false);
    assert!(!has(&asked, "POST /enter"), "{asked:?}");
    assert!(has(&asked, "POST /find"), "{asked:?}");
    assert!(has(&asked, "POST /register"), "{asked:?}");
}

#[test]
fn login_forms_are_not_tried_when_that_is_off() {
    login_forms_are_left_when_told("", "fastest");
}

#[test]
fn login_forms_are_not_tried_when_that_is_off_against_live_browser() {
    if webprobe_core::crawl::chromium_binary().is_none() {
        return;
    }
    login_forms_are_left_when_told("Chromium", "normal");
}

/// What a crawl asks for on a site whose comment and script name addresses.
fn asked_of_hidden(most: usize) -> (Vec<String>, Vec<String>) {
    crate::test_checks();
    webprobe_core::register_runtime();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = asked.clone();
    let port = lab_serve(l, move |method, path, _| {
        seen.lock().unwrap().push(format!("{method} {path}"));
        let (status, kind, text) = match path {
            "/" => (
                "200 OK",
                "text/html",
                "<!-- old: /old/admin.php /old/logout /pic/a.png --><h1>shop</h1>\
                 <script src=/app.js></script>",
            ),
            "/app.js" => (
                "200 OK",
                "application/javascript",
                "fetch('/api/orders'); fetch('/api/gone'); fetch('/api/delete/1');",
            ),
            "/old/admin.php" => (
                "200 OK",
                "text/html",
                "<form action=/old/save method=post><input name=what><button>Save</button></form>\
                 <a href=/old/next>next</a>",
            ),
            "/api/orders" => ("200 OK", "application/json", "[1]"),
            "/old/next" => ("200 OK", "text/html", "<h1>next</h1>"),
            "/old/save" => ("200 OK", "text/html", "<h1>saved</h1>"),
            _ => ("404 Not Found", "text/html", "<h1>nothing here</h1>"),
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.strategy = "fastest".into();
    cfg.crawl.api_definitions = false;
    cfg.crawl.hidden_links = most;
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_only(&shared, &[format!("http://127.0.0.1:{port}/")]);
    let kept = shared
        .crawl
        .items
        .snapshot()
        .iter()
        .map(|e| e.path.clone())
        .collect();
    let asked = asked.lock().unwrap();
    (asked.clone(), kept)
}

#[test]
fn what_only_comments_and_scripts_name_is_asked_for_last() {
    let has = |list: &[String], what: &str| list.iter().any(|a| a == what);
    let (asked, kept) = asked_of_hidden(1000);
    // The page a comment names, and what its link and its form lead to.
    for found in [
        "GET /old/admin.php",
        "GET /old/next",
        "POST /old/save",
        "GET /api/orders",
    ] {
        assert!(has(&asked, found), "{found}: {asked:?}");
    }
    for left in ["GET /old/logout", "GET /api/delete/1", "GET /pic/a.png"] {
        assert!(!has(&asked, left), "{left}: {asked:?}");
    }
    assert!(has(&kept, "/old/admin.php"), "{kept:?}");
    // Not there, so nothing to audit.
    assert!(
        has(&asked, "GET /api/gone") && !has(&kept, "/api/gone"),
        "{kept:?}"
    );
    assert_eq!(asked.iter().filter(|a| *a == "GET /api/orders").count(), 1);

    let (asked, _) = asked_of_hidden(0);
    assert!(
        !asked
            .iter()
            .any(|a| a.contains("/old/") || a.contains("/api/")),
        "{asked:?}"
    );
}
