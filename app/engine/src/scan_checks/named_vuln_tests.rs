//! Loopback labs for the named-vulnerability probes: each has a server
//! that shows the flaw and one that does not.

use std::sync::Arc;
use std::time::Duration;

use super::tests::lab_serve;
use super::*;
use webprobe_support::sync::Mutex;

type Oob = Vec<(String, String, String)>;

fn response(extra: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// A lab answering with `handler(request)`, keeping every request.
fn lab(handler: impl Fn(&str) -> String + Send + Sync + 'static) -> (u16, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(listener, move |_, _, raw| {
        log.lock().push(raw.to_string());
        handler(raw)
    });
    (port, seen)
}

/// Scan `target` with only `check` on and the WebProbe extra checks on.
fn scan(port: u16, check: &str, target: &str, oob: &Oob) -> Arc<crate::net::Shared> {
    let raw = format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    scan_request(port, check, &raw, oob)
}

/// [`scan`] of any request.
fn scan_request(port: u16, check: &str, raw: &str, oob: &Oob) -> Arc<crate::net::Shared> {
    let mut words = raw.split(' ');
    let (method, target) = (words.next().unwrap(), words.next().unwrap());
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if id != check {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    shared
        .scan_cfg
        .extra_checks
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let mut e = crate::net::HistEntry {
        method: method.into(),
        host: "127.0.0.1".into(),
        port,
        path: target.into(),
        ..Default::default()
    };
    e.req_raw = raw.as_bytes().to_vec().into();
    crate::scan::start_active_scan(shared.clone(), e, oob, &[]);
    shared.scan.wait_idle(None);
    shared
}

fn issues(shared: &crate::net::Shared) -> Vec<(String, String)> {
    shared
        .issues
        .lock()
        .iter()
        .map(|i| (i.name.clone(), i.confidence.clone()))
        .collect()
}

fn header<'a>(raw: &'a str, name: &str) -> Option<&'a str> {
    raw.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// The product of the first `A*B` after `before`.
fn product(text: &str, before: &str) -> Option<u64> {
    let rest = text.split_once(before)?.1;
    let (a, rest) = rest.split_once('*')?;
    let b: String = rest.chars().take_while(char::is_ascii_digit).collect();
    Some(a.parse::<u64>().ok()? * b.parse::<u64>().ok()?)
}

#[test]
fn shellshock_is_reported_when_the_shell_does_the_arithmetic() {
    let (port, _) = lab(|raw| {
        let ua = header(raw, "User-Agent").unwrap_or_default();
        match product(ua, "wpss$((") {
            Some(n) if ua.starts_with("() {") => response("", &format!("wpss{n}\n")),
            _ => response("", "hello"),
        }
    });
    let shared = scan(port, "active.shellshock", "/cgi-bin/status", &Vec::new());
    assert_eq!(
        issues(&shared),
        [(SHELLSHOCK_ISSUE.to_string(), "Certain".to_string())]
    );
}

#[test]
fn shellshock_is_reported_when_only_the_delay_shows() {
    let (port, _) = lab(|raw| {
        let ua = header(raw, "User-Agent").unwrap_or_default();
        if let Some((_, n)) = ua.split_once("/bin/sleep ")
            && let Ok(n) = n.parse::<u64>()
        {
            std::thread::sleep(Duration::from_secs(n));
        }
        response("", "hello")
    });
    let shared = scan(port, "active.shellshock", "/cgi-bin/status", &Vec::new());
    assert_eq!(
        issues(&shared),
        [(SHELLSHOCK_ISSUE.to_string(), "Firm".to_string())]
    );
}

#[test]
fn a_server_that_only_echoes_the_headers_has_no_shellshock() {
    let (port, seen) = lab(|raw| response("", raw));
    let shared = scan(port, "active.shellshock", "/cgi-bin/status", &Vec::new());
    assert!(issues(&shared).is_empty(), "{:?}", issues(&shared));
    assert_eq!(seen.lock().len(), 3, "baseline, arithmetic, one sleep");
}

#[test]
fn struts_is_reported_when_the_expression_sets_a_response_header() {
    let (port, _) = lab(|raw| {
        let ct = header(raw, "Content-Type").unwrap_or_default();
        match product(ct, "\"\"+(") {
            Some(n) if ct.starts_with("%{") => {
                response(&format!("X-WebProbe-Struts: {n}\r\n"), "ok")
            }
            _ => response("", "ok"),
        }
    });
    let shared = scan(
        port,
        "active.struts-content-type",
        "/upload.action",
        &Vec::new(),
    );
    assert_eq!(
        issues(&shared),
        [(STRUTS_ISSUE.to_string(), "Certain".to_string())]
    );
}

#[test]
fn a_server_that_ignores_the_content_type_has_no_struts_issue() {
    let (port, seen) = lab(|raw| response("", raw));
    let shared = scan(
        port,
        "active.struts-content-type",
        "/upload.action",
        &Vec::new(),
    );
    assert!(issues(&shared).is_empty(), "{:?}", issues(&shared));
    assert_eq!(seen.lock().len(), 3, "baseline and both expression marks");
}

fn collaborator(domain: &str) -> Oob {
    log4shell_slots(b"GET /s?q=1 HTTP/1.1\r\n\r\n")
        .into_iter()
        .enumerate()
        .map(|(n, slot)| (slot, format!("tok{n}"), format!("tok{n}.{domain}")))
        .collect()
}

fn lookup(token: &str) -> webprobe_collab::collaborator::Interaction {
    webprobe_collab::collaborator::Interaction {
        id: 1,
        at: 0,
        source: "127.0.0.1".into(),
        token: Some(token.into()),
        detail: webprobe_collab::collaborator::InteractionDetail::Dns(
            webprobe_collab::collaborator::DnsInteraction {
                qname: format!("{token}.oast.test"),
                qtype: 1,
                raw_query: Vec::new(),
            },
        ),
    }
}

#[test]
fn log4shell_is_reported_when_the_server_looks_the_name_up() {
    let (port, seen) = lab(|_| response("", "ok"));
    let shared = scan(port, LOG4SHELL_ID, "/s?q=1", &collaborator("oast.test"));
    assert!(issues(&shared).is_empty(), "nothing before the lookup");
    let sent = seen.lock().last().cloned().unwrap();
    assert!(
        header(&sent, "User-Agent").is_some_and(|v| v == "${jndi:ldap://tok0.oast.test/ua}"),
        "{sent}"
    );
    assert!(sent.starts_with("GET /s?q=%24"), "{sent}");
    // The vulnerable server resolved the User-Agent's name.
    let found = shared.oob.match_interactions(&[lookup("tok0")]);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, LOG4SHELL_ISSUE);
    assert_eq!(found[0].insertion_point, "User-Agent");
}

#[test]
fn log4shell_stays_quiet_when_no_name_is_looked_up() {
    let (port, _) = lab(|_| response("", "ok"));
    let shared = scan(port, LOG4SHELL_ID, "/s?q=1", &collaborator("oast.test"));
    assert!(shared.oob.match_interactions(&[lookup("other")]).is_empty());
    assert!(issues(&shared).is_empty());
}

#[test]
fn log4shell_is_skipped_and_says_so_without_a_collaborator_server() {
    for oob in [Vec::new(), collaborator("local")] {
        let (port, seen) = lab(|_| response("", "ok"));
        let shared = scan(port, LOG4SHELL_ID, "/s?q=1", &oob);
        assert_eq!(seen.lock().len(), 1, "the baseline only");
        assert!(shared.oob.is_pending_empty());
        assert!(
            shared
                .events
                .lock()
                .iter()
                .any(|l| l.contains("Log4Shell check skipped"))
        );
    }
}

#[test]
fn the_named_probes_send_nothing_without_the_webprobe_extra_checks() {
    for check in [
        "active.shellshock",
        "active.struts-content-type",
        LOG4SHELL_ID,
    ] {
        let (port, seen) = lab(|_| response("", "ok"));
        let shared = crate::net::Shared::in_memory();
        let mut cfg = crate::scan_config::ScanConfig::default();
        for (id, ..) in crate::scan::check_catalogue() {
            if id != check {
                cfg.disabled_checks.insert(id.into());
            }
        }
        *crate::scan_config::shared_config(&shared).lock() = cfg;
        let mut e = crate::net::HistEntry {
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/".into(),
            ..Default::default()
        };
        e.req_raw = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .into_bytes()
            .into();
        crate::scan::start_active_scan(shared.clone(), e, &collaborator("oast.test"), &[]);
        shared.scan.wait_idle(None);
        assert_eq!(seen.lock().len(), 1, "{check}");
    }
}

/// A page that shows the home page for every value it does not know fetches
/// nothing (#1834).
#[test]
fn a_fallback_page_is_not_a_server_side_fetch() {
    let (port, seen) = lab(|raw| {
        if raw.starts_with("GET /robots.txt ") {
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
        } else if raw.starts_with("GET /?page=about ") {
            response("", "All about this laboratory\n")
        } else {
            response("", "Welcome to the home page\n")
        }
    });
    let shared = scan(port, "active.ssrf-in-band", "/?page=about", &Vec::new());
    assert!(issues(&shared).is_empty(), "{:?}", issues(&shared));
    assert!(
        seen.lock().iter().any(|r| r.contains(".invalid")),
        "the control was sent"
    );
}

#[test]
fn a_page_that_fetches_a_url_is_reported() {
    let (port, _) = lab(|raw| {
        let target = raw.split(' ').nth(1).unwrap_or_default();
        let robots = "User-agent: * # of the laboratory\n";
        match target.strip_prefix("/fetch?url=").map(util::url_decode) {
            Some(url) if url.contains("://127.0.0.1:") && url.ends_with("/robots.txt") => {
                response("", robots)
            }
            Some(_) => response("", "that could not be fetched\n"),
            None if target == "/robots.txt" => response("", robots),
            None => response("", "Welcome to the home page\n"),
        }
    });
    let target = "/fetch?url=http%3A%2F%2Fcdn.test%2Flogo";
    let shared = scan(port, "active.ssrf-in-band", target, &Vec::new());
    assert_eq!(
        issues(&shared),
        [(SSRF_IN_BAND_ISSUE.to_string(), "Firm".to_string())]
    );
}

fn login(port: u16) -> String {
    let body = r#"{"user":"ana","password":"x"}"#;
    format!(
        "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// A request id in every answer is not an operator that worked (#1834).
#[test]
fn a_random_request_id_is_not_a_nosql_injection() {
    let ids = std::sync::atomic::AtomicUsize::new(0);
    let (port, seen) = lab(move |_| {
        let id = ids.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        response(
            "",
            &format!(r#"{{"error":"invalid credentials","requestId":"{id}"}}"#),
        )
    });
    let shared = scan_request(port, "active.nosql-injection", &login(port), &Vec::new());
    assert!(issues(&shared).is_empty(), "{:?}", issues(&shared));
    assert!(
        seen.lock().iter().any(|r| r.contains("$ne")),
        "the operator was sent"
    );
}

/// A login that the operator opens is found, also when each answer carries
/// a request id.
#[test]
fn a_login_opened_by_an_operator_is_a_nosql_injection() {
    let ids = std::sync::atomic::AtomicUsize::new(0);
    let (port, _) = lab(move |raw| {
        let id = ids.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let body = format!(r#"{{"requestId":"{id}"}}"#);
        if raw.contains("$ne") {
            response("", &body)
        } else {
            response("", &body).replacen("200 OK", "401 Unauthorized", 1)
        }
    });
    let shared = scan_request(port, "active.nosql-injection", &login(port), &Vec::new());
    let found = issues(&shared);
    assert!(!found.is_empty());
    assert!(found.iter().all(|(n, _)| n == NOSQL_ISSUE), "{found:?}");
}

/// A WebSocket server. `greet` gets the Cookie header and the number of the
/// connection, and gives the first message, or None to refuse.
fn socket_lab(
    greet: impl Fn(Option<&str>, usize) -> Option<String> + Send + Sync + 'static,
) -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for (n, mut s) in listener.incoming().flatten().enumerate() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let mut raw = Vec::new();
            let mut byte = [0u8; 1];
            while !raw.ends_with(b"\r\n\r\n") && matches!(s.read(&mut byte), Ok(1)) {
                raw.push(byte[0]);
            }
            let raw = String::from_utf8_lossy(&raw).into_owned();
            let Some(text) = greet(header(&raw, "Cookie"), n) else {
                let _ = s.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                continue;
            };
            let _ = s.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            );
            let _ = s.write_all(&crate::net::build_ws_frame(0x81, text.as_bytes(), false));
        }
    });
    port
}

fn scan_socket(port: u16) -> Arc<crate::net::Shared> {
    let raw = format!(
        "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nOrigin: http://127.0.0.1:{port}\r\nCookie: theme=dark\r\n\r\n"
    );
    scan_request(port, "active.cswsh", &raw, &Vec::new())
}

/// A public socket whose first message carries a new session id each time,
/// as Socket.IO's does (#1834).
#[test]
fn a_socket_with_a_random_greeting_is_not_hijackable() {
    let shared = scan_socket(socket_lab(|_, n| Some(format!(r#"0{{"sid":"{n}"}}"#))));
    assert!(issues(&shared).is_empty(), "{:?}", issues(&shared));
}

#[test]
fn a_socket_that_depends_on_the_cookies_is_hijackable() {
    let hit = [(CSWSH_ISSUE.to_string(), "Firm".to_string())];
    let greets_by_name =
        socket_lab(|cookie, _| Some(cookie.map_or("hello guest", |_| "hello ana").to_string()));
    assert_eq!(issues(&scan_socket(greets_by_name)), hit);
    // Refused without them, and a first message that is never the same.
    let refuses = socket_lab(|cookie, n| cookie.map(|_| format!("hello {n}")));
    assert_eq!(issues(&scan_socket(refuses)), hit);
}
