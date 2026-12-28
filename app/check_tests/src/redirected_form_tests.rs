//! A form whose answer is a redirect: it is audited at its own address, and
//! the form on the page it leads to is found.

use std::sync::Arc;
use webprobe_core::sync::Mutex;

use crate::wsdl_tests::lab_serve;

/// The value of the field `name` in a form's body.
fn field(body: &str, name: &str) -> String {
    (body.split('&'))
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| webprobe_core::util::url_decode(value))
        .unwrap_or_default()
}

/// Obscura tells the crawl less about a redirect than Chromium does.
#[test]
fn both_forms_of_a_redirect_are_audited_at_their_own_addresses() {
    use webprobe_core::paths;
    let installed = [
        ("Obscura", paths::obscura().is_ok()),
        ("Chromium", paths::chromium().is_ok()),
    ];
    for (engine, _) in installed.into_iter().filter(|(_, there)| *there) {
        forms_and_script(engine);
    }
}

fn forms_and_script(engine: &str) {
    crate::test_checks();
    webprobe_core::register_runtime();
    let posts: Arc<Mutex<Vec<String>>> = Arc::default();
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let (sent, got) = (posts.clone(), asked.clone());
    // The start page's script saves a word, and is led to what was saved.
    let script = "<script>fetch('/save', {method: 'POST', body: 'word=abc', \
                  headers: {'Content-Type': 'application/x-www-form-urlencoded'}})</script>";
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    // Nothing links to /note: only the first form leads there.
    let port = lab_serve(l, move |method, target, raw| {
        let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        if method == "POST" {
            sent.lock().push(format!("{target} {body}"));
        } else {
            got.lock().push(format!("{target} {body}"));
        }
        let form = |to: &str, name: &str| {
            format!("<form method=post action={to}><input name={name}></form>")
        };
        let (status, header, text) = match (method, target) {
            ("GET", "/") => ("200 OK", "", format!("<a href=/address>go</a>{script}")),
            ("POST", "/save") => ("303 See Other", "Location: /saved\r\n", String::new()),
            ("GET", "/saved") => ("200 OK", "", "saved".to_string()),
            ("GET", "/address") => ("200 OK", "", form("/address", "street")),
            ("POST", "/address") => {
                let street = field(body, "street");
                if street.len() > 8 || !street.chars().all(|c| c.is_ascii_alphabetic()) {
                    ("200 OK", "", format!("<p>no such street: {street}</p>"))
                } else {
                    ("302 Found", "Location: /note\r\n", String::new())
                }
            }
            ("GET", "/note") => ("200 OK", "", form("/note", "note")),
            ("POST", "/note") => (
                "200 OK",
                "",
                format!("<p>noted {}</p>", field(body, "note")),
            ),
            _ => ("404 Not Found", "", "no".to_string()),
        };
        format!(
            "HTTP/1.1 {status}\r\n{header}Content-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if !id.contains("xss") {
            cfg.disabled_checks.insert(id.into());
        }
    }
    cfg.crawl.strategy = "faster".into();
    cfg.crawl.engine = engine.into();
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_and_audit(&shared, &[format!("http://127.0.0.1:{port}/")], false);
    let mut scripting: Vec<String> = (shared.issues.lock().iter())
        .filter(|i| i.name.contains("scripting"))
        .map(|i| i.path.split('?').next().unwrap_or_default().to_string())
        .collect();
    scripting.sort();
    scripting.dedup();
    let posts = posts.lock();
    let astray = |p: &&String| p.starts_with("/note ") && p.contains("street=");
    assert_eq!(posts.iter().find(astray), None, "{engine}");
    let saves = posts.iter().filter(|p| p.starts_with("/save ")).count();
    assert!(saves > 5, "{engine}: /save was not audited: {posts:?}");
    assert_eq!(scripting, ["/address", "/note"], "{engine}: {posts:?}");
    assert!(
        !asked.lock().iter().any(|a| a.contains("word=")),
        "{engine}: a GET has the POST's body"
    );
}
