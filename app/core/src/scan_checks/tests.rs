use super::*;

#[test]
fn react2shell_requires_the_specific_marker() {
    assert!(react2shell_hit("500", r#"...E{"digest":"abc"}..."#));
    // generic error words alone are just an error page, not React2Shell
    assert!(!react2shell_hit("500", "Error: invalid digest supplied"));
    assert!(!react2shell_hit("200", r#"E{"digest":"abc"}"#));
}

fn xpath_response(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[test]
fn user_agent_variant_follows_burps_mobile_token_list() {
    // Desktop UAs (and a missing header) get the iPhone string.
    let iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 5_1 like Mac OS X) AppleWebKit/534.46 (KHTML, like Gecko) Version/5.1 Mobile/9B176 Safari/7534.48.3";
    let ie9 = "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Win64; x64; Trident/5.0)";
    assert_eq!(ua_variant(None), iphone);
    assert_eq!(
        ua_variant(Some(
            "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/121.0"
        )),
        iphone
    );
    // Every mobile token of burp.Zxly.java:34-45 flips to IE9.
    for ua in [
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)",
        "Mozilla/5.0 (Linux; Android 14)",
        "BlackBerry9700/5.0",
        "HTC Desire",
        "SymbianOS/9.4",
        "NokiaN95",
        "SAMSUNG-GT-S5230",
        "MOT-V3",
        "SonyEricssonK800i",
    ] {
        assert_eq!(ua_variant(Some(ua)), ie9, "{ua}");
    }
    // Case does not matter.
    assert_eq!(ua_variant(Some("IPHONE")), ie9);
}

#[test]
fn xpath_boolean_detection_requires_a_repeated_true_false_difference() {
    let baseline = xpath_response("baseline");
    let found = xpath_boolean_detection(
        &baseline,
        crate::variations::Accuracy::Normal,
        "1",
        |payload| {
            let body = if payload.contains("true()") && !payload.contains("not(true())") {
                "allowed"
            } else {
                "denied"
            };
            Some(xpath_response(body))
        },
    );
    assert!(found.is_some());
    let absent =
        xpath_boolean_detection(&baseline, crate::variations::Accuracy::Normal, "1", |_| {
            Some(xpath_response("same"))
        });
    assert!(absent.is_none());
    let reflected = xpath_boolean_detection(
        &baseline,
        crate::variations::Accuracy::Normal,
        "1",
        |payload| Some(xpath_response(&format!("echo {payload}"))),
    );
    assert!(
        reflected.is_none(),
        "payload reflection alone is not an XPath vulnerability: {reflected:?}"
    );
}

/// The registries are the run order; reordering changes which duplicate
/// is reported first and must be deliberate.
#[test]
fn registry_order_is_pinned() {
    let points: Vec<&str> = POINT_CHECKS.iter().map(|c| c.id()).collect();
    assert_eq!(
        points,
        [
            "active.light-probes",
            "active.external-interaction",
            "active.os-command-injection",
            "active.file-path-traversal",
            "active.link-manipulation",
            "active.css-injection",
            "active.client-side-hpp",
            "active.form-action-hijacking",
            "active.file-path-manipulation",
            "active.ssi-injection",
            "active.server-side-template-injection",
            "active.xss-reflected",
            "active.client-side-template-injection",
            "active.php-code-injection",
            "active.input-returned-reflected",
            "active.http-response-header-injection",
            "active.open-redirection",
            "active.sql-injection-error",
            "active.sql-injection-boolean",
            "active.xml-injection-collaborator",
            "active.xml-injection-error",
            "active.ldap-injection",
            "active.smtp-header-injection",
            "active.stored-echo",
            "active.jwt",
            "active.expression-language-injection",
            "active.xpath-injection",
        ]
    );
    // Stage A4 (burp.Zwp6) runs once per stored-input pair.
    assert_eq!(
        STORED_CHECKS.iter().map(|c| c.id()).collect::<Vec<_>>(),
        [
            "active.xss-stored",
            "active.link-manipulation-stored",
            "active.css-injection-stored",
            "active.client-side-hpp-stored",
            "active.form-action-hijacking-stored"
        ]
    );
    let requests: Vec<(&str, Scope, Option<&str>)> = REQUEST_CHECKS
        .iter()
        .map(|c| (c.id(), c.scope(), c.group()))
        .collect();
    assert_eq!(
        requests,
        [
            ("active.cors", Scope::Request, Some(BURP_GROUP)),
            (
                "active.path-relative-style-sheet-import",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            ("active.http-trace-enabled", Scope::Host, Some(BURP_GROUP)),
            ("active.robots-txt", Scope::Host, Some(BURP_GROUP)),
            ("active.react2shell", Scope::Host, Some(BURP_GROUP)),
            ("active.tls-certificate", Scope::Host, Some(BURP_GROUP)),
            ("active.openapi-definition", Scope::Host, Some(BURP_GROUP)),
            (
                "active.flash-cross-domain-policy",
                Scope::Host,
                Some(BURP_GROUP)
            ),
            (
                "active.silverlight-cross-domain-policy",
                Scope::Host,
                Some(BURP_GROUP)
            ),
            ("active.collaborator-everywhere", Scope::Host, None),
            (
                "active.server-trace-echo",
                Scope::Request,
                Some(SERVER_GROUP)
            ),
            (
                "active.server-options-methods",
                Scope::Request,
                Some(SERVER_GROUP)
            ),
            ("active.header-manipulation", Scope::Request, None),
            ("active.xxe-file-read", Scope::Request, None),
            (
                "active.xml-entity-expansion",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            ("active.csrf", Scope::Request, None),
            ("active.http-put-enabled", Scope::Host, None),
            ("active.aspnet-tracing", Scope::Host, None),
            ("active.aspnet-debugging", Scope::Host, None),
            ("active.graphql-introspection", Scope::Request, None),
            ("active.graphql-suggestions", Scope::Request, None),
            ("active.graphql-content-type", Scope::Request, None),
            ("active.spoofable-client-ip", Scope::Request, None),
            ("active.referer-dependent-response", Scope::Request, None),
            ("active.user-agent-dependent-response", Scope::Request, None),
            ("active.broken-access-control", Scope::Request, None),
            ("active.backup-file", Scope::Request, None),
            ("active.graphql-endpoint-discovered", Scope::Host, None),
            ("active.web-cache-poisoning", Scope::Request, None),
            ("active.web-cache-deception", Scope::Request, None),
            ("active.dom-xss", Scope::Request, Some(BURP_GROUP)),
            (
                "active.dom-javascript-injection",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-open-redirection",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-cookie-manipulation",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-data-manipulation",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-link-manipulation",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-websocket-poisoning",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            ("active.dom-dos", Scope::Request, Some(BURP_GROUP)),
            (
                "active.dom-ajax-header-manipulation",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-storage-manipulation",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-web-message-manipulation",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-json-injection",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-xpath-injection",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-document-domain",
                Scope::Request,
                Some(BURP_GROUP)
            ),
            (
                "active.dom-prototype-pollution",
                Scope::Request,
                Some(BURP_GROUP)
            ),
        ]
    );
    let mut ids: Vec<&str> = points
        .iter()
        .copied()
        .chain(requests.iter().map(|r| r.0))
        .collect();
    ids.sort();
    ids.dedup();
    assert_eq!(
        ids.len(),
        POINT_CHECKS.len() + REQUEST_CHECKS.len(),
        "ids must be unique"
    );
}

/// A check that ports a Burp check names Burp's issue, so its issues
/// get Burp's type id; WebProbe's own probes name theirs and get 0.
#[test]
fn check_issue_names_resolve_to_burp_types() {
    let own = [
        "active.light-probes",
        "active.stored-echo",
        "active.server-trace-echo",
        "active.server-options-methods",
        "active.header-manipulation",
    ];
    let issues = POINT_CHECKS
        .iter()
        .map(|c| (c.id(), c.issue()))
        .chain(REQUEST_CHECKS.iter().map(|c| (c.id(), c.issue())));
    for (id, issue) in issues {
        assert_eq!(
            issue_type_id(issue) == 0,
            own.contains(&id),
            "{id}: {issue}"
        );
    }
}

#[test]
fn every_burp_issue_name_has_a_type() {
    for name in KB_ISSUE_NAMES.lines() {
        assert_ne!(issue_type_id(name), 0, "{name}");
    }
    assert_eq!(KB_ISSUE_TYPES.len(), KB_ISSUE_NAMES.lines().count());
    assert_eq!(issue_type_id("SQL injection"), 0x0010_0200);
    assert_eq!(
        issue_type_id("External service interaction (DNS)"),
        3_146_240
    );
    assert_eq!(
        issue_type_id("Active probe: TRACE method enabled (cross-site tracing)"),
        0
    );
    use crate::burp_checks::CorsKind;
    for k in [
        CorsKind::Generic,
        CorsKind::Arbitrary,
        CorsKind::Subdomains,
        CorsKind::Unencrypted,
    ] {
        assert_ne!(issue_type_id(k.kb_name()), 0, "{}", k.kb_name());
    }
}

#[test]
fn kind_applicability() {
    let pt = |kind: IpKind| InsertionPoint::new(kind, "x", "v");
    let multipart_file = pt(IpKind::Multipart {
        index: 0,
        filename: Some("a.txt".into()),
    });
    let multipart_plain = pt(IpKind::Multipart {
        index: 0,
        filename: None,
    });
    assert!(PhpCodeInjection.applies_to(&multipart_file));
    assert!(!PhpCodeInjection.applies_to(&multipart_plain));
    assert!(!PhpCodeInjection.applies_to(&pt(IpKind::Query)));
    assert!(!XmlInjectionError.applies_to(&pt(IpKind::Header)));
    assert!(XmlInjectionError.applies_to(&pt(IpKind::Cookie)));
}

#[test]
fn point_rules_follow_the_burp_check_classes() {
    let pt = |kind: IpKind, name: &str, value: &str| InsertionPoint::new(kind, name, value);
    let ua = pt(IpKind::Header, "User-Agent", "Mozilla");
    let referer = pt(IpKind::Header, "Referer", "https://h/");
    let xff = pt(IpKind::Header, "X-Forwarded-For", "1.2.3.4");
    let folder = pt(IpKind::PathFolder(0), "URL path folder 1", "api");
    // burp.Zexx / Zgcg: no URL path folders, no User-Agent or Referer.
    for c in [&SsiInjection as &dyn PointCheck, &SmtpHeaderInjection] {
        assert!(
            !c.applies_to(&ua) && !c.applies_to(&referer) && !c.applies_to(&folder),
            "{}",
            c.id()
        );
        assert!(c.applies_to(&xff), "{}", c.id());
    }
    // burp.Zibp.ZZ (Zp3a): no headers at all.
    for c in [&PathTraversal as &dyn PointCheck, &FilePathManipulation] {
        assert!(!c.applies_to(&xff), "{}", c.id());
    }
    assert!(PathTraversal.applies_to(&folder));
    // burp.Zp3a.Zw: file path manipulation never on URL path points nor
    // on an http(s) URL value.
    assert!(
        !FilePathManipulation.applies_to(&folder)
            && !FilePathManipulation.applies_to(&pt(
                IpKind::PathFilename(1),
                "URL path filename",
                "styles.css"
            ))
    );
    assert!(
        !FilePathManipulation.applies_to(&pt(IpKind::Query, "f", "https://x/a.txt"))
            && FilePathManipulation.applies_to(&pt(IpKind::Query, "f", "a/b.txt"))
    );
    // burp.Zxfo: no folders, no User-Agent; Zibp.ZU: no true / false values.
    assert!(
        !ExternalInteraction.applies_to(&ua)
            && !ExternalInteraction.applies_to(&folder)
            && ExternalInteraction.applies_to(&referer)
    );
    assert!(
        !ExternalInteraction.applies_to(&pt(IpKind::Query, "f", "TRUE"))
            && !ExternalInteraction.applies_to(&pt(IpKind::Query, "f", "a\u{2}b"))
    );
    // burp.Zx8l: no true / false values (the query value is decoded first).
    assert!(
        !OsCommandInjection.applies_to(&pt(IpKind::Query, "f", "%66alse"))
            && OsCommandInjection.applies_to(&pt(IpKind::Query, "f", "1"))
    );
}

#[test]
fn recorder_picks_probe_and_control() {
    let r = Recorder::default();
    r.note("a", b"GET /a", Some(&b"HTTP/1.1 200 OK\r\n\r\nA"[..]));
    r.note("b", b"GET /b", Some(&b"HTTP/1.1 200 OK\r\n\r\nB"[..]));
    r.note("a", b"GET /a2", None);
    r.note("c", b"GET /c", Some(&b"HTTP/1.1 404 Not Found\r\n\r\n"[..]));
    assert_eq!(&*r.last("a").unwrap().request, b"GET /a2");
    assert_eq!(&*r.next_after("a").unwrap().request, b"GET /c");
    assert!(r.next_after("c").is_none());
    assert!(r.last("zz").is_none());
    assert_eq!(r.since_last("b").len(), 3);
}

/// R-10 batch 1 host checks against a live lab: PUT store/retrieve,
/// trace.axd with the tracecontent span, DEBUG with the 500 marker.
#[test]
fn r10_host_checks_against_a_live_lab() {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};
    let files: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let files_t = files.clone();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let files = files_t.clone();
            std::thread::spawn(move || {
                let mut s = s;
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut raw = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    let n = s.read(&mut buf).unwrap_or(0);
                    raw.extend_from_slice(&buf[..n]);
                    let done = String::from_utf8_lossy(&raw)
                        .find("\r\n\r\n")
                        .is_some_and(|h| {
                            let cl = String::from_utf8_lossy(&raw[..h])
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                                })
                                .unwrap_or(0);
                            raw.len() >= h + 4 + cl
                        });
                    if n == 0 || done {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&raw).to_string();
                let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
                let method = head.split_whitespace().next().unwrap_or("").to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let resp = if method == "PUT" {
                    files.lock().unwrap().insert(path, body.as_bytes().to_vec());
                    "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else if method == "GET" && path == "/trace.axd" {
                    let b = "<html><body><span class=\"tracecontent\">trace</span></body></html>";
                    format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                } else if method == "DEBUG" {
                    let b = "DebugSessionID corrupted or not provided.";
                    format!("HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                } else if method == "GET" {
                    match files.lock().unwrap().get(&path) {
                        Some(b) => format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", b.len(), String::from_utf8_lossy(b)),
                        None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                    }
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    let shared = crate::net::Shared::new();
    let host = format!("127.0.0.1:{port}");
    // Only the three checks under test run.
    let mut cfg = crate::scan_config::ScanConfig::default();
    let keep = [
        "active.http-put-enabled",
        "active.aspnet-tracing",
        "active.aspnet-debugging",
    ];
    for (id, ..) in crate::scan::check_catalogue() {
        if !keep.contains(&id) {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *shared.scan_config.lock().unwrap() = cfg;
    let mut e = crate::net::HistEntry {
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/".into(),
        ..Default::default()
    };
    e.req_raw = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n")
        .into_bytes()
        .into();
    crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(60) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!shared.scan.is_busy(), "scan did not finish");
    let issues = shared.issues.lock().unwrap();
    let got: Vec<(&str, &str, &str)> = issues
        .iter()
        .map(|i| (i.name.as_str(), i.sev.as_str(), i.confidence.as_str()))
        .collect();
    assert!(
        got.contains(&("HTTP PUT method is enabled", "high", "Certain")),
        "{got:?}"
    );
    assert!(
        got.contains(&("ASP.NET tracing enabled", "high", "Certain")),
        "{got:?}"
    );
    assert!(
        got.contains(&("ASP.NET debugging enabled", "medium", "Firm")),
        "{got:?}"
    );
}

/// One lab request/response cycle: read a full request (headers plus
/// Content-Length body), answer with the handler's response.
fn lab_serve(
    l: std::net::TcpListener,
    handler: impl Fn(&str, &str, &str) -> String + Send + Sync + 'static,
) -> u16 {
    use std::io::{Read, Write};
    let port = l.local_addr().unwrap().port();
    let handler = std::sync::Arc::new(handler);
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let handler = handler.clone();
            std::thread::spawn(move || {
                let mut s = s;
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut raw = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    let n = s.read(&mut buf).unwrap_or(0);
                    raw.extend_from_slice(&buf[..n]);
                    let done = String::from_utf8_lossy(&raw)
                        .find("\r\n\r\n")
                        .is_some_and(|h| {
                            let cl = String::from_utf8_lossy(&raw[..h])
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                                })
                                .unwrap_or(0);
                            raw.len() >= h + 4 + cl
                        });
                    if n == 0 || done {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&raw).to_string();
                let (head, _) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
                let method = head.split_whitespace().next().unwrap_or("").to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let _ = s.write_all(handler(&method, &path, &text).as_bytes());
            });
        }
    });
    port
}

/// Run one scan against the lab with only `keep` checks enabled and
/// return the (name, severity, confidence) of every issue it raises.
fn lab_scan(
    port: u16,
    keep: &[&str],
    method: &str,
    path: &str,
    req_raw: String,
) -> Vec<(String, String, String)> {
    let shared = crate::net::Shared::new();
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if !keep.contains(&id) {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *shared.scan_config.lock().unwrap() = cfg;
    let mut e = crate::net::HistEntry {
        method: method.into(),
        host: "127.0.0.1".into(),
        port,
        path: path.into(),
        ..Default::default()
    };
    e.req_raw = req_raw.into_bytes().into();
    crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(60) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!shared.scan.is_busy(), "scan did not finish");
    let issues = shared.issues.lock().unwrap();
    issues
        .iter()
        .map(|i| (i.name.clone(), i.sev.clone(), i.confidence.clone()))
        .collect()
}

/// R-10 follow-up: the entity-expansion check end to end. The lab
/// behaves like a quadratic parser, expanding whatever probe it gets;
/// a plain lab that never expands must stay silent.
#[test]
fn xml_entity_expansion_against_a_live_lab() {
    let expander = |_method: &str, _path: &str, raw: &str| {
        let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");
        let expanded = (|| {
            let e0 = body.find("<!ENTITY ")? + "<!ENTITY ".len();
            let name_end = body[e0..].find('0')? + e0;
            let name = &body[e0..name_end];
            let seed_start = body[name_end..].find('"')? + name_end + 1;
            let seed_end = body[seed_start..].find('"')? + seed_start;
            let seed = &body[seed_start..seed_end];
            let depth = if body.contains(&format!("<!ENTITY {name}3")) {
                3
            } else if body.contains(&format!("<!ENTITY {name}2")) {
                2
            } else {
                return None;
            };
            Some(seed.repeat(1 << depth))
        })();
        match expanded {
            Some(b) => format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len()),
            None => "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnone".to_string(),
        }
    };
    let audit = |host: &str| {
        let body = r#"<?xml version="1.0"?><order><id>7</id></order>"#;
        format!("POST /order HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    };
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, expander);
    let got = lab_scan(
        port,
        &["active.xml-entity-expansion"],
        "POST",
        "/order",
        audit(&format!("127.0.0.1:{port}")),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "XML entity expansion" && s == "medium" && c == "Firm"),
        "expanding parser: {got:?}"
    );
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_m, _p, _r| {
        "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnone".to_string()
    });
    let got = lab_scan(
        port,
        &["active.xml-entity-expansion"],
        "POST",
        "/order",
        audit(&format!("127.0.0.1:{port}")),
    );
    assert!(
        !got.iter().any(|(n, ..)| n == "XML entity expansion"),
        "plain parser must stay quiet: {got:?}"
    );
}

/// R-13 (b) vertical slice: a page passing location.hash into
/// document.write is DOM-based XSS; a page that never touches the
/// hash is not. Skipped when no Chromium is available.
#[test]
fn dom_xss_hash_slice_against_a_live_lab() {
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/xss") {
            "<html><body><script>document.write('<p>' + location.hash.slice(1) + '</p>');</script></body></html>"
        } else if path.starts_with("/searchsrc") {
            "<html><body><script>document.write('<p>' + new URLSearchParams(location.search).get('wpdom') + '</p>');</script></body></html>"
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/xss",
        format!("GET /xss HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Cross-site scripting (DOM-based)" && s == "high" && c == "Firm"),
        "{got:?}"
    );
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/benign",
        format!("GET /benign HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        !got.iter()
            .any(|(n, ..)| n == "Cross-site scripting (DOM-based)"),
        "{got:?}"
    );
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/searchsrc",
        format!("GET /searchsrc HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Cross-site scripting (DOM-based)" && s == "high" && c == "Firm"),
        "location.search source: {got:?}"
    );
}

/// R-13 batch 1: the JavaScript-injection, open-redirection and
/// cookie-manipulation DOM families against live lab pages driven by a
/// real browser. Skipped when no Chromium is available.
#[test]
fn dom_families_batch1_against_a_live_lab() {
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/js-inj") {
            "<html><body><script>eval(location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/openredir") {
            "<html><body><script>window.open(location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/cookie") {
            "<html><body><script>document.cookie = 'x=' + location.hash.slice(1);</script></body></html>"
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    });
    let host = format!("127.0.0.1:{port}");
    let expect = [
        (
            "/js-inj",
            "active.dom-javascript-injection",
            "JavaScript injection (DOM-based)",
            "high",
            "Firm",
        ),
        (
            "/openredir",
            "active.dom-open-redirection",
            "Open redirection (DOM-based)",
            "low",
            "Tentative",
        ),
        (
            "/cookie",
            "active.dom-cookie-manipulation",
            "Cookie manipulation (DOM-based)",
            "low",
            "Firm",
        ),
    ];
    for (page, id, name, sev, conf) in expect {
        let got = lab_scan(
            port,
            &[id],
            "GET",
            page,
            format!("GET {page} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        assert!(
            got.iter()
                .any(|(n, s, c)| n == name && s == sev && c == conf),
            "{name}: {got:?}"
        );
    }
    // A benign page reports none of the three.
    let got = lab_scan(
        port,
        &[
            "active.dom-javascript-injection",
            "active.dom-open-redirection",
            "active.dom-cookie-manipulation",
        ],
        "GET",
        "/benign2",
        format!("GET /benign2 HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(got.is_empty(), "{got:?}");
}

/// R-13 batch 2: the storage, JSON-injection, XPath-injection and
/// document-domain DOM families against live lab pages driven by a
/// real browser. Skipped when no Chromium is available.
#[test]
fn dom_families_batch2_against_a_live_lab() {
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/storage") {
            "<html><body><script>localStorage.setItem('k', location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/json") {
            "<html><body><script>JSON.parse(location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/xpath") {
            "<html><body><script>document.evaluate(location.hash.slice(1), document, null, 0, null);</script></body></html>"
        } else if path.starts_with("/domain") {
            "<html><body><script>document.domain = location.hash.slice(1);</script></body></html>"
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    });
    let host = format!("127.0.0.1:{port}");
    let expect = [
        (
            "/storage",
            "active.dom-storage-manipulation",
            "HTML5 storage manipulation (DOM-based)",
            "info",
            "Firm",
        ),
        (
            "/json",
            "active.dom-json-injection",
            "Client-side JSON injection (DOM-based)",
            "low",
            "Firm",
        ),
        (
            "/xpath",
            "active.dom-xpath-injection",
            "Client-side XPath injection (DOM-based)",
            "low",
            "Firm",
        ),
        (
            "/domain",
            "active.dom-document-domain",
            "Document domain manipulation (DOM-based)",
            "medium",
            "Firm",
        ),
    ];
    for (page, id, name, sev, conf) in expect {
        let got = lab_scan(
            port,
            &[id],
            "GET",
            page,
            format!("GET {page} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        assert!(
            got.iter()
                .any(|(n, s, c)| n == name && s == sev && c == conf),
            "{name}: {got:?}"
        );
    }
    let got = lab_scan(
        port,
        &[
            "active.dom-storage-manipulation",
            "active.dom-json-injection",
            "active.dom-xpath-injection",
            "active.dom-document-domain",
        ],
        "GET",
        "/benign3",
        format!("GET /benign3 HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(got.is_empty(), "{got:?}");
}

/// R-13 batch 3: the WebSocket-poisoning, denial-of-service and
/// Ajax-header DOM families against live lab pages driven by a real
/// browser. Skipped when no Chromium is available.
#[test]
fn dom_families_batch3_against_a_live_lab() {
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/ws-statics") {
            // the sink only runs when the constructor kept its constants
            "<html><body><script>if (WebSocket.OPEN === 1) { new WebSocket(location.hash.slice(1)); }</script></body></html>"
        } else if path.starts_with("/ws") {
            "<html><body><script>new WebSocket(location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/dos") {
            "<html><body><script>new RegExp(location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/ajax") {
            "<html><body><script>new XMLHttpRequest().setRequestHeader('X-T', location.hash.slice(1));</script></body></html>"
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    });
    let host = format!("127.0.0.1:{port}");
    let expect = [
        (
            "/ws",
            "active.dom-websocket-poisoning",
            "WebSocket URL poisoning (DOM-based)",
            "high",
            "Firm",
        ),
        (
            "/ws-statics",
            "active.dom-websocket-poisoning",
            "WebSocket URL poisoning (DOM-based)",
            "high",
            "Firm",
        ),
        (
            "/dos",
            "active.dom-dos",
            "Denial of service (DOM-based)",
            "info",
            "Firm",
        ),
        (
            "/ajax",
            "active.dom-ajax-header-manipulation",
            "Ajax request header manipulation (DOM-based)",
            "low",
            "Firm",
        ),
    ];
    for (page, id, name, sev, conf) in expect {
        let got = lab_scan(
            port,
            &[id],
            "GET",
            page,
            format!("GET {page} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        assert!(
            got.iter()
                .any(|(n, s, c)| n == name && s == sev && c == conf),
            "{name}: {got:?}"
        );
    }
    let got = lab_scan(
        port,
        &[
            "active.dom-websocket-poisoning",
            "active.dom-dos",
            "active.dom-ajax-header-manipulation",
        ],
        "GET",
        "/benign4",
        format!("GET /benign4 HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(got.is_empty(), "{got:?}");
}

/// R-13 batch 4: the setter-heavy DOM families (data manipulation,
/// link manipulation, setAttribute onclick as XSS) against live lab
/// pages driven by a real browser. Skipped when no Chromium is
/// available.
#[test]
fn dom_families_batch4_against_a_live_lab() {
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/datamanip") {
            "<html><body><script>document.body.textContent = location.hash.slice(1);</script></body></html>"
        } else if path.starts_with("/linkmanip") {
            "<html><body><script>var f = document.createElement('form'); f.action = location.hash.slice(1);</script></body></html>"
        } else if path.starts_with("/xss-setattr") {
            "<html><body><script>document.body.setAttribute('onclick', location.hash.slice(1));</script></body></html>"
        } else if path.starts_with("/pushstate-state") {
            // only the state object (argument 0) carries it: not a sink hit
            "<html><body><script>history.pushState({x: location.hash}, '', '/clean');</script></body></html>"
        } else if path.starts_with("/pushstate") {
            // the URL argument carries the source value: a hit
            "<html><body><script>history.pushState({}, '', '/p' + location.hash);</script></body></html>"
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    });
    let host = format!("127.0.0.1:{port}");
    let expect = [
        (
            "/datamanip",
            "active.dom-data-manipulation",
            "DOM data manipulation (DOM-based)",
            "info",
            "Firm",
        ),
        (
            "/linkmanip",
            "active.dom-link-manipulation",
            "Link manipulation (DOM-based)",
            "low",
            "Firm",
        ),
        (
            "/xss-setattr",
            "active.dom-xss",
            "Cross-site scripting (DOM-based)",
            "high",
            "Firm",
        ),
    ];
    for (page, id, name, sev, conf) in expect {
        let got = lab_scan(
            port,
            &[id],
            "GET",
            page,
            format!("GET {page} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        assert!(
            got.iter()
                .any(|(n, s, c)| n == name && s == sev && c == conf),
            "{name}: {got:?}"
        );
    }
    let got = lab_scan(
        port,
        &[
            "active.dom-data-manipulation",
            "active.dom-link-manipulation",
            "active.dom-xss",
        ],
        "GET",
        "/benign5",
        format!("GET /benign5 HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(got.is_empty(), "{got:?}");
    // history.pushState/replaceState: the URL argument is the sink
    let got = lab_scan(
        port,
        &["active.dom-data-manipulation"],
        "GET",
        "/pushstate",
        format!("GET /pushstate HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, ..)| n == "DOM data manipulation (DOM-based)"),
        "URL argument: {got:?}"
    );
    let got = lab_scan(
        port,
        &["active.dom-data-manipulation"],
        "GET",
        "/pushstate-state",
        format!("GET /pushstate-state HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        !got.iter()
            .any(|(n, ..)| n == "DOM data manipulation (DOM-based)"),
        "state object must not be recorded: {got:?}"
    );
}

/// Tentative confidence (burp.Zwf8.Zd flag 4). The lab inlines a
/// minimal window.jQuery (no network). Skipped when no Chromium is
/// available.
#[test]
fn dom_jquery_sinks_are_tentative_against_a_live_lab() {
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/jquery") {
            r#"<html><body><script>
window.jQuery = window.$ = function () { return Object.create(jQuery.fn); };
jQuery.fn = jQuery.prototype = {
  html: function (v) { this.v = v; return this; },
  attr: function (n, v) { return this; }
};
setTimeout(function () { jQuery('<p>x</p>').html(location.hash.slice(1)); }, 50);
</script></body></html>"#
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/jquery",
        format!("GET /jquery HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Cross-site scripting (DOM-based)"
                && s == "high"
                && c == "Tentative"),
        "jQuery sink: {got:?}"
    );
}

/// R-13 web-message family: a page passing location.hash into
/// window.postMessage is HTML5 web message manipulation (DOM-based).
/// Skipped when no Chromium is available.
#[test]
fn dom_web_message_against_a_live_lab() {
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/webmsg-url") {
            "<html><body><script>window.postMessage(location.href, '*');</script></body></html>"
        } else if path.starts_with("/webmsg") {
            "<html><body><script>window.postMessage(location.hash.slice(1), '*');</script></body></html>"
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-web-message-manipulation"],
        "GET",
        "/webmsg",
        format!("GET /webmsg HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter().any(
            |(n, s, c)| n == "HTML5 web message manipulation (DOM-based)"
                && s == "info"
                && c == "Firm"
        ),
        "postMessage sink: {got:?}"
    );
    let got = lab_scan(
        port,
        &["active.dom-web-message-manipulation"],
        "GET",
        "/benign",
        format!("GET /benign HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        !got.iter()
            .any(|(n, ..)| n == "HTML5 web message manipulation (DOM-based)"),
        "{got:?}"
    );
    // posting the page URL itself (iframe resize, analytics) is not
    // web message manipulation even though the probe URL carries the
    // canary
    let got = lab_scan(
        port,
        &["active.dom-web-message-manipulation"],
        "GET",
        "/webmsg-url",
        format!("GET /webmsg-url HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        !got.iter()
            .any(|(n, ..)| n == "HTML5 web message manipulation (DOM-based)"),
        "whole-URL post must not report: {got:?}"
    );
}

/// R-13 reflected-DOM variant: a page whose response copies the wpdom
/// canary into a JavaScript string literal and passes it to a sink is
/// the reflected variant; the plain location.hash page stays the DOM
/// variant. Skipped when no Chromium is available.
#[test]
fn dom_xss_reflected_variant_against_a_live_lab() {
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, raw| {
        let body = if path.starts_with("/reflxss") {
            let c = raw
                .split("wpdom=")
                .nth(1)
                .and_then(|r| r.split(['&', ' ']).next())
                .unwrap_or("");
            format!("<html><body><script>var t = '{c}'; document.write('<p>' + t + '</p>');</script></body></html>")
        } else if path.starts_with("/xss") {
            "<html><body><script>document.write('<p>' + location.hash.slice(1) + '</p>');</script></body></html>".to_string()
        } else {
            "<html><body><p>hello</p></body></html>".to_string()
        };
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/reflxss",
        format!("GET /reflxss HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter().any(
            |(n, s, c)| n == "Cross-site scripting (reflected DOM-based)"
                && s == "high"
                && c == "Firm"
        ),
        "reflected variant: {got:?}"
    );
    assert!(
        !got.iter()
            .any(|(n, ..)| n == "Cross-site scripting (DOM-based)"),
        "not the plain variant: {got:?}"
    );
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/xss",
        format!("GET /xss HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Cross-site scripting (DOM-based)" && s == "high" && c == "Firm"),
        "plain variant: {got:?}"
    );
}

/// R-13 stored-DOM variant: the lab stores wpdom values beginning
/// with 's' (the stored canary) and embeds the last one in a
/// JavaScript string literal of every page, which the page passes to
/// document.write: the stored variant, not the plain or reflected
/// ones. Skipped when no Chromium is available.
#[test]
fn dom_xss_stored_variant_against_a_live_lab() {
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stored = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let stored2 = stored.clone();
    let port = lab_serve(l, move |_method, path, raw| {
        if let Some(v) = raw
            .split("wpdom=")
            .nth(1)
            .and_then(|r| r.split(['&', ' ']).next())
        {
            if v.starts_with('s') {
                *stored2.lock().unwrap() = v.to_string();
            }
        }
        let body = if path.starts_with("/storexss") {
            let s = stored2.lock().unwrap().clone();
            format!("<html><body><script>var t = '{s}'; document.write('<p>' + t + '</p>');</script></body></html>")
        } else {
            "<html><body><p>hello</p></body></html>".to_string()
        };
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-xss"],
        "GET",
        "/storexss",
        format!("GET /storexss HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Cross-site scripting (stored DOM-based)"
                && s == "high"
                && c == "Firm"),
        "stored variant: {got:?}"
    );
    assert!(
        !got.iter()
            .any(|(n, ..)| n == "Cross-site scripting (DOM-based)"
                || n == "Cross-site scripting (reflected DOM-based)"),
        "not the other variants: {got:?}"
    );
}

/// R-13 prototype pollution: a page deep-merging the query string
/// with a qs-style bracket parser pollutes Object.prototype from
/// __proto__[key]; a page filtering those keys does not. Skipped when
/// no Chromium is available.
#[test]
fn dom_prototype_pollution_against_a_live_lab() {
    if crate::crawl::chromium_binary().is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, _raw| {
        let body = if path.starts_with("/vulnpp") {
            r#"<html><body><script>
var cfg = {};
function setpath(o, parts, v) { var cur = o; for (var i = 0; i < parts.length - 1; i++) { if (typeof cur[parts[i]] !== 'object' || cur[parts[i]] === null) { cur[parts[i]] = {}; } cur = cur[parts[i]]; } cur[parts[parts.length - 1]] = v; }
location.search.replace(/^\?/, '').split('&').forEach(function (p) { var kv = p.split('='); var parts = kv[0].split('[').map(function (x) { return x.replace(/\]$/, ''); }); setpath(cfg, parts, decodeURIComponent(kv[1] || '')); });
</script></body></html>"#
        } else if path.starts_with("/safepp") {
            r#"<html><body><script>
var cfg = {};
function setpath(o, parts, v) { var cur = o; for (var i = 0; i < parts.length - 1; i++) { if (typeof cur[parts[i]] !== 'object' || cur[parts[i]] === null) { cur[parts[i]] = {}; } cur = cur[parts[i]]; } cur[parts[parts.length - 1]] = v; }
location.search.replace(/^\?/, '').split('&').forEach(function (p) { var kv = p.split('='); var parts = kv[0].split('[').map(function (x) { return x.replace(/\]$/, ''); }); if (parts[0] === '__proto__' || parts[0] === 'constructor' || parts[0] === 'prototype') { return; } setpath(cfg, parts, decodeURIComponent(kv[1] || '')); });
</script></body></html>"#
        } else {
            "<html><body><p>hello</p></body></html>"
        };
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    });
    let host = format!("127.0.0.1:{port}");
    let got = lab_scan(
        port,
        &["active.dom-prototype-pollution"],
        "GET",
        "/vulnpp",
        format!("GET /vulnpp HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Client-side prototype pollution" && s == "info" && c == "Firm"),
        "vulnerable merge: {got:?}"
    );
    let got = lab_scan(
        port,
        &["active.dom-prototype-pollution"],
        "GET",
        "/safepp",
        format!("GET /safepp HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(
        !got.iter()
            .any(|(n, ..)| n == "Client-side prototype pollution"),
        "filtered merge: {got:?}"
    );
}

/// R-10 batch 2: the three GraphQL checks against a live endpoint.
/// The lab answers the introspection query with a schema, the
/// `query{__type}` probe with a suggestion error, and the query in
/// every carrying style (JSON body, GET parameter, form body).
#[test]
fn r10_graphql_checks_against_a_live_lab() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, _path, raw| {
        let (body, ct) = if raw.contains("__schema") {
            (r#"{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":null,"types":[]}}}"#.to_string(), "application/json")
        } else if raw.contains("__typename") {
            (
                r#"{"data":{"__typename":"Query"}}"#.to_string(),
                "application/json",
            )
        } else if raw.contains("query{__type}") || raw.contains("query%7B__type%7D") {
            (r#"{"errors":[{"message":"Field '__type' must have a selection of subfields. Did you mean '__type { ... }'?"}]}"#.to_string(), "application/json")
        } else {
            (
                r#"{"data":{"user":{"name":"alice"}}}"#.to_string(),
                "application/json",
            )
        };
        format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    });
    let host = format!("127.0.0.1:{port}");
    let req = format!("POST /graphql HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: 32\r\n\r\n{{\"query\":\"query{{ user {{ name }} }}\"}}");
    let got = lab_scan(
        port,
        &[
            "active.graphql-introspection",
            "active.graphql-suggestions",
            "active.graphql-content-type",
        ],
        "POST",
        "/graphql",
        req,
    );
    let got: Vec<(&str, &str, &str)> = got
        .iter()
        .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
        .collect();
    assert!(
        got.contains(&("GraphQL introspection enabled", "low", "Certain")),
        "{got:?}"
    );
    assert!(
        got.contains(&("GraphQL suggestions enabled", "low", "Certain")),
        "{got:?}"
    );
    assert!(
        got.contains(&("GraphQL content type not validated", "low", "Certain")),
        "{got:?}"
    );
}

/// R-10 batch 3: SpoofableClientIp and BackupFile against a live lab.
/// The lab echoes the X-Forwarded-For value in its page and serves a
/// copy of /files/index.php at /files/index.php~; everything else
/// under /files/ is a 404, so the random-name controls stay flat.
#[test]
fn r10_spoofable_ip_and_backup_file_against_a_live_lab() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, path, raw| {
        let xff = raw.lines().find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("x-forwarded-for:")
                .map(|v| v.trim().to_string())
        });
        let client = xff.unwrap_or_else(|| "direct".into());
        let (status, body) = match path {
            "/files/index.php" => (
                "200 OK",
                format!("<html><body>files<!-- client {client} --></body></html>"),
            ),
            "/files/index.php~" => ("200 OK", "<?php // backup source ?>".to_string()),
            _ => ("404 Not Found", String::new()),
        };
        format!("HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    });
    let host = format!("127.0.0.1:{port}");
    let req = format!("GET /files/index.php HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let got = lab_scan(
        port,
        &["active.spoofable-client-ip", "active.backup-file"],
        "GET",
        "/files/index.php",
        req,
    );
    let got: Vec<(&str, &str, &str)> = got
        .iter()
        .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
        .collect();
    assert!(
        got.contains(&("Spoofable client IP address", "info", "Tentative")),
        "{got:?}"
    );
    assert!(got.contains(&("Backup file", "info", "Certain")), "{got:?}");
}

/// R-10 G.15: the lab serves the same page with or without the
/// session cookie on /open (broken access control) and 403s without
/// it on /guarded (enforced). The check must report /open only.
#[test]
fn r10_broken_access_control_against_a_live_lab() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, target, raw| {
        let authed = raw.to_ascii_lowercase().contains("\r\ncookie:");
        let (status, body) = match (target.split('?').next().unwrap_or(""), authed) {
            ("/open", _) => (
                "200 OK",
                "<html><head><title>account</title></head><body>same</body></html>".to_string(),
            ),
            ("/guarded", true) => (
                "200 OK",
                "<html><head><title>account</title></head><body>same</body></html>".to_string(),
            ),
            ("/guarded", false) => (
                "403 Forbidden",
                "<html><head><title>denied</title></head></html>".to_string(),
            ),
            _ => ("404 Not Found", String::new()),
        };
        format!("HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    });
    let host = format!("127.0.0.1:{port}");
    // Session material removed (cookie + x-*) and the page unchanged:
    // reported.
    let req = format!("GET /open HTTP/1.1\r\nHost: {host}\r\nCookie: sid=abc\r\nX-Csrf: t\r\n\r\n");
    let got = lab_scan(port, &["active.broken-access-control"], "GET", "/open", req);
    assert!(
        got.iter()
            .any(|(i, s, c)| i == "Broken access control" && s == "info" && c == "Tentative"),
        "{got:?}"
    );
    // The response changes without the session: not reported.
    let req = format!("GET /guarded HTTP/1.1\r\nHost: {host}\r\nCookie: sid=abc\r\n\r\n");
    let got = lab_scan(
        port,
        &["active.broken-access-control"],
        "GET",
        "/guarded",
        req,
    );
    assert!(got.is_empty(), "{got:?}");
    // Nothing to remove: not reported.
    let req = format!("GET /open HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let got = lab_scan(port, &["active.broken-access-control"], "GET", "/open", req);
    assert!(got.is_empty(), "{got:?}");
    // A non-GET/POST audit is skipped: the replay models GET/POST
    // semantics only.
    let req = format!("HEAD /open HTTP/1.1\r\nHost: {host}\r\nCookie: sid=abc\r\n\r\n");
    let got = lab_scan(
        port,
        &["active.broken-access-control"],
        "HEAD",
        "/open",
        req,
    );
    assert!(got.is_empty(), "HEAD audit must be skipped: {got:?}");
}

/// R-10 web cache poisoning (Zp22 / Zg1g rule): reported only when a
/// clean request with the probe's cache buster gets the poisoned page
/// back. The lab reflects X-Forwarded-Host; with `cache` on it caches
/// whole responses keyed on the full request target (path + query).
fn cache_lab(cache: bool) -> u16 {
    let store = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::<
        String,
        String,
    >::new()));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    lab_serve(l, move |_method, target, raw| {
        if cache {
            if let Some(hit) = store.lock().unwrap().get(target) {
                return hit.clone();
            }
        }
        let xfh = raw
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("x-forwarded-host")
                    .then(|| v.trim().to_string())
            })
            .unwrap_or_else(|| "lab.test".into());
        let body = format!(
            "<html><head><script src=\"//{xfh}/app.js\"></script></head><body>home</body></html>"
        );
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        if cache {
            store
                .lock()
                .unwrap()
                .insert(target.to_string(), resp.clone());
        }
        resp
    })
}

#[test]
fn r10_cache_poisoning_needs_a_clean_retrieval() {
    let keep = ["active.web-cache-poisoning"];
    let port = cache_lab(true);
    let req = format!("GET /home HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let got = lab_scan(port, &keep, "GET", "/home", req);
    assert!(
        got.iter()
            .any(|(n, s, c)| n == "Web cache poisoning" && s == "high" && c == "Certain"),
        "cached lab: {got:?}"
    );
    // Reflection with no cache: never poisoning.
    let port = cache_lab(false);
    let req = format!("GET /home HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let got = lab_scan(port, &keep, "GET", "/home", req);
    assert!(
        !got.iter().any(|(n, ..)| n == "Web cache poisoning"),
        "uncached lab: {got:?}"
    );
}

/// R-10 point checks: Expression Language and XPath injection against
/// a live lab. The lab "evaluates" Burp's EL probe (echoing d1 z b z
/// d2 back) and answers a value with a trailing quote with an XPath
/// error message.
#[test]
fn r10_el_and_xpath_against_a_live_lab() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, |_method, target, _raw| {
        let q = target
            .split_once('?')
            .map(|(_, q)| q.to_string())
            .unwrap_or_default();
        let v = q
            .split('&')
            .find_map(|kv| kv.strip_prefix("name="))
            .unwrap_or("");
        let v = util::url_decode(&v.replace('+', " "));
        let el = regex::Regex::new(r#"([a-z]+)\$\{"z([a-z]+)z"\.toString\(\)\.replace\("([a-z]+)", "([a-z]+)"\)\}([a-z]+)"#).unwrap();
        let body = if let Some(c) = el.captures(&v) {
            format!(
                "<html><body>profile {}{}{}{}{}</body></html>",
                &c[1], "z", &c[4], "z", &c[5]
            )
        } else if v.ends_with('\'') || v.ends_with('"') {
            "<html><body>javax.xml.xpath.XPathExpressionException: Unexpected quote</body></html>"
                .to_string()
        } else {
            "<html><body>profile page</body></html>".to_string()
        };
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    });
    let host = format!("127.0.0.1:{port}");
    let req = format!("GET /profile?name=x HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let got = lab_scan(
        port,
        &[
            "active.expression-language-injection",
            "active.xpath-injection",
        ],
        "GET",
        "/profile?name=x",
        req,
    );
    let got: Vec<(&str, &str, &str)> = got
        .iter()
        .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
        .collect();
    assert!(
        got.contains(&("Expression Language injection", "high", "Certain")),
        "{got:?}"
    );
    assert!(
        got.contains(&("XPath injection", "high", "Firm")),
        "{got:?}"
    );
}

#[test]
fn collaborator_everywhere_builds_burps_request_set() {
    let collab = |slot: &str| Some(format!("{slot}.oast.test"));
    let probes = everywhere_probes("shop.test:8080", "shop.test", 8080, true, false, &collab);
    let first_lines: Vec<&str> = probes
        .iter()
        .map(|p| p.request.split("\r\n").next().unwrap())
        .collect();
    assert_eq!(
        first_lines,
        vec![
            "GET / HTTP/1.1",
            "GET / HTTP/1.1",
            "GET / HTTP/1.1",
            "GET @authfrag.oast.test/ HTTP/1.1",
            "GET http://absurl.oast.test/ HTTP/1.1",
            "GET / HTTP/1.1",
            "CONNECT connect.oast.test:443 HTTP/1.1"
        ]
    );
    assert!(probes[0].request.contains("\r\nHost: host.oast.test\r\nPragma: no-cache\r\nCache-Control: no-cache, no-transform\r\nConnection: close\r\n\r\n"));
    assert!(probes[1]
        .request
        .contains("\r\nHost: shop.test:8080\r\nX-Forwarded-Host: xfh.oast.test\r\n"));
    assert!(probes[2]
        .request
        .contains("\r\nHost: shop.test:8080@hostauth.oast.test\r\n"));
    // One request carries the six client-IP / Referer headers, an id each.
    let combined = &probes[5];
    assert_eq!(
        combined.ids.iter().map(|(s, _, _)| *s).collect::<Vec<_>>(),
        vec!["xff", "tci", "xrip", "referer", "wap", "scraped"]
    );
    assert!(combined.request.contains(
        "\r\nReferer: http://referer.oast.test/\r\nX-WAP-Profile: http://wap.oast.test/wap.xml\r\n"
    ));
    assert_eq!(combined.ids[3].2, "HTTP Referer header");
    // Behind an upstream proxy: no request-line variants (Zs61.Zu).
    let proxied = everywhere_probes("shop.test", "shop.test", 80, false, false, &collab);
    assert_eq!(proxied.len(), 4);
    assert!(
        probes.iter().all(|p| p.sni.is_none()),
        "no SNI variant over plain HTTP"
    );
    // No Collaborator ids: nothing to send.
    assert!(everywhere_probes("h", "h", 80, true, true, &|_| None).is_empty());
}

/// D-12: an HTTPS target adds burp.Zs61.Zu's SNI request after the
/// request-line variants and before the combined headers (also behind
/// an upstream proxy: it sits outside the direct-only branch).
#[test]
fn collaborator_everywhere_sni_probe_for_https_targets() {
    let collab = |slot: &str| Some(format!("{slot}.oast.test"));
    for direct in [true, false] {
        let probes = everywhere_probes("shop.test", "shop.test", 443, direct, true, &collab);
        let slots: Vec<&str> = probes.iter().map(|p| p.ids[0].0).collect();
        let want: &[&str] = if direct {
            &[
                "host", "xfh", "hostauth", "authfrag", "absurl", "sni", "xff", "connect",
            ]
        } else {
            &["host", "xfh", "hostauth", "sni", "xff"]
        };
        assert_eq!(slots, want);
        let sni = probes.iter().find(|p| p.ids[0].0 == "sni").unwrap();
        assert_eq!(sni.sni.as_deref(), Some("sni.oast.test"));
        assert_eq!(sni.request, "GET / HTTP/1.1\r\nHost: sni.oast.test\r\nPragma: no-cache\r\nCache-Control: no-cache, no-transform\r\nConnection: close\r\n\r\n");
        assert_eq!(
            sni.ids,
            vec![(
                "sni",
                "sni.oast.test".to_string(),
                "SSL SNI value and the HTTP Host header"
            )]
        );
        assert_eq!(probes.iter().filter(|p| p.sni.is_some()).count(), 1);
    }
}

/// D-12 at a loopback HTTPS lab: the scan's Collaborator-everywhere
/// check connects to the target and sends the SNI probe with the
/// Collaborator name in the ClientHello; every other request carries
/// the target's own name.
#[test]
fn collaborator_everywhere_sends_the_sni_probe_to_a_tls_lab() {
    let shared = crate::net::Shared::new();
    let (port, log) = crate::net::tls_sni_lab(&shared);
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if id != "active.collaborator-everywhere" {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *shared.scan_config.lock().unwrap() = cfg;
    let mut e = crate::net::HistEntry {
        method: "GET".into(),
        host: "localhost".into(),
        port,
        path: "/".into(),
        https: true,
        ..Default::default()
    };
    e.req_raw = format!("GET / HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n")
        .into_bytes()
        .into();
    let oob: Vec<(String, String, String)> = ["host", "sni"]
        .iter()
        .map(|s| {
            (
                format!("#host:ce:{s}"),
                format!("tok{s}"),
                format!("tok{s}.oast.test"),
            )
        })
        .collect();
    crate::scan::start_active_scan(shared.clone(), e, &oob, &[]);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(60) {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(!shared.scan.is_busy(), "scan did not finish");
    let seen: Vec<(Option<String>, Option<String>)> = log
        .lock()
        .unwrap()
        .iter()
        .map(|(_, sni, head)| {
            (
                sni.clone(),
                head.lines()
                    .find_map(|l| l.strip_prefix("Host: ").map(str::to_string)),
            )
        })
        .collect();
    let s = |v: &str| Some(v.to_string());
    assert!(
        seen.contains(&(s("toksni.oast.test"), s("toksni.oast.test"))),
        "{seen:?}"
    );
    assert!(
        seen.contains(&(s("localhost"), s("tokhost.oast.test"))),
        "{seen:?}"
    );
    assert_eq!(
        seen.iter()
            .filter(|(sni, _)| sni.as_deref() != Some("localhost"))
            .count(),
        1,
        "{seen:?}"
    );
}

#[test]
fn inband_oob_resource_load_uses_burps_text() {
    let token = "abc123xyz";
    let marker = crate::collaborator::inband_marker(token);
    assert_eq!(marker, "zyx321cba");
    let resp = format!(
        "HTTP/1.1 200 OK\r\n\r\n<p>Preview: <html><body>{}</body></html></p>",
        marker.to_uppercase()
    );
    assert!(inband_hit(resp.as_bytes(), token), "searched ignoring case");
    assert!(
        !inband_hit(b"HTTP/1.1 200 OK\r\n\r\nabc123xyz", token),
        "the id echoed as sent is not the served content"
    );
    let e = HistEntry {
        host: "h".into(),
        path: "/p?u=1".into(),
        ..Default::default()
    };
    let delivery = crate::oob::delivery_sentence(
        "The payload",
        "abc123xyz.oast.test",
        "<b>u</b> parameter",
        "",
    );
    let i = oob_resource_load_issue(
        &e,
        &delivery,
        "GET /p?u=x HTTP/1.1\r\n\r\n",
        resp.as_bytes(),
    );
    assert_eq!(
        (i.name.as_str(), i.sev.as_str(), i.confidence.as_str()),
        ("Out-of-band resource load (HTTP)", "high", "Certain")
    );
    assert_eq!(
        i.detail,
        "It is possible to induce the application to retrieve the contents of an arbitrary external URL and return those contents in its own response.<br><br>The payload <b>abc123xyz.oast.test</b> was submitted in the <b>u</b> parameter.<br><br>The application performed an HTTP request to the specified domain. The response from that request was then included in the application's own response."
    );
    assert_eq!(i.evidence.len(), 1);
}
