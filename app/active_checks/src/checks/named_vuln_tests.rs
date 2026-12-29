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
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: target.into(),
        ..Default::default()
    };
    e.req_raw = format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
        .into_bytes()
        .into();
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
    crate::test_checks();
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
    crate::test_checks();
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
    crate::test_checks();
    let (port, seen) = lab(|raw| response("", raw));
    let shared = scan(port, "active.shellshock", "/cgi-bin/status", &Vec::new());
    assert!(issues(&shared).is_empty(), "{:?}", issues(&shared));
    assert_eq!(seen.lock().len(), 3, "baseline, arithmetic, one sleep");
}

#[test]
fn struts_is_reported_when_the_expression_sets_a_response_header() {
    crate::test_checks();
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
    crate::test_checks();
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

pub(super) fn lookup(token: &str) -> webprobe_collab::collaborator::Interaction {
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
    crate::test_checks();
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

/// Scan a POST of `body` to `/s` with only the Log4Shell check on. The
/// Collaborator slots are the ones the check asks for this request.
fn scan_body(port: u16, content_type: &str, body: &str) -> (Arc<crate::net::Shared>, Oob) {
    let raw = format!(
        "POST /s HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let oob: Oob = log4shell_slots(raw.as_bytes())
        .into_iter()
        .enumerate()
        .map(|(n, slot)| (slot, format!("tok{n}"), format!("tok{n}.oast.test")))
        .collect();
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if id != LOG4SHELL_ID {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    shared
        .scan_cfg
        .extra_checks
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let mut e = crate::net::HistEntry {
        method: "POST".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/s".into(),
        ..Default::default()
    };
    e.req_raw = raw.into_bytes().into();
    crate::scan::start_active_scan(shared.clone(), e, &oob, &[]);
    shared.scan.wait_idle(None);
    (shared, oob)
}

/// The body of a raw request.
fn body_of(raw: &str) -> &str {
    raw.split_once("\r\n\r\n").map_or("", |(_, body)| body)
}

#[test]
fn log4shell_payloads_go_in_the_values_of_each_kind_of_body() {
    crate::test_checks();
    let multipart = "--xx\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nann\r\n--xx\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhi\r\n--xx--\r\n";
    let bodies = [
        (
            "application/x-www-form-urlencoded",
            "user=ann&note=hi",
            // A form body is URL-encoded.
            vec!["user=%24%7bjndi", "note=%24%7bjndi"],
        ),
        (
            "application/json",
            r#"{"user":"ann","more":{"note":"hi"}}"#,
            vec![r#""user":"${jndi:ldap://"#, r#""note":"${jndi:ldap://"#],
        ),
        (
            "multipart/form-data; boundary=xx",
            multipart,
            vec!["name=\"user\"\r\n\r\n${jndi:ldap://", "name=\"note\"\r\n\r\n${jndi:ldap://"],
        ),
        (
            "application/xml",
            "<o><user>ann</user><note>hi</note></o>",
            vec!["<user>${jndi:ldap://", "<note>${jndi:ldap://"],
        ),
    ];
    for (content_type, body, wanted) in bodies {
        let (port, seen) = lab(|_| response("", "ok"));
        let (shared, oob) = scan_body(port, content_type, body);
        let (_, token, domain) = oob
            .iter()
            .find(|(slot, ..)| slot == "#log4shell:body")
            .unwrap_or_else(|| panic!("no body slot for {content_type}"));
        let seen = seen.lock().clone();
        assert_eq!(seen.len(), 3, "baseline, headers, body: {content_type}");
        // The request with the header payloads keeps the body as it was.
        assert_eq!(body_of(&seen[1]), body, "{content_type}");
        let sent = body_of(&seen[2]).to_ascii_lowercase();
        for part in wanted {
            assert!(sent.contains(&part.to_ascii_lowercase()), "{content_type}: {sent}");
        }
        assert!(
            sent.contains(domain) || sent.contains(&domain.replace('.', "%2e")),
            "{content_type}: {sent}"
        );
        // The body request keeps the headers as they were.
        assert!(!seen[2].split("\r\n\r\n").next().unwrap().contains("jndi"));
        assert!(issues(&shared).is_empty(), "nothing before the lookup");
        let found = shared.oob.match_interactions(&[lookup(token)]);
        assert_eq!(found.len(), 1, "{content_type}");
        assert_eq!(found[0].name, LOG4SHELL_ISSUE);
        assert_eq!(found[0].insertion_point, "request body");
    }
}

#[test]
fn log4shell_sends_no_body_request_when_the_body_has_no_values() {
    crate::test_checks();
    let (port, seen) = lab(|_| response("", "ok"));
    let (_, oob) = scan_body(port, "application/octet-stream", "");
    assert!(oob.iter().all(|(slot, ..)| slot != "#log4shell:body"));
    assert_eq!(seen.lock().len(), 2, "baseline and headers");
}

#[test]
fn log4shell_stays_quiet_when_no_name_is_looked_up() {
    crate::test_checks();
    let (port, _) = lab(|_| response("", "ok"));
    let shared = scan(port, LOG4SHELL_ID, "/s?q=1", &collaborator("oast.test"));
    assert!(shared.oob.match_interactions(&[lookup("other")]).is_empty());
    assert!(issues(&shared).is_empty());
}

#[test]
fn log4shell_is_skipped_and_says_so_without_a_collaborator_server() {
    crate::test_checks();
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
    crate::test_checks();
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
