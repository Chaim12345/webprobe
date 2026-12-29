// Split from scan.rs (L5, issue #35): the file's cfg(test) suite.
// Every item in this file is test-only code gated by #[cfg(test)] in mod.rs.
use crate::checks;
use webprobe_passive_checks::*;

/// #1299: mail sent to a plain external-interaction payload (no SMTP
/// header injection in play) is Burp's "External service interaction
/// (SMTP)": high, certain, reported once, and the payload stays live for
/// its DNS and HTTP interactions.
#[test]
fn smtp_to_a_plain_payload_is_an_external_service_interaction() {
    use webprobe_collab::collaborator::{Interaction, InteractionDetail, SmtpInteraction};
    let shared = net::Shared::in_memory();
    let base = ScanIssue {
        host: "127.0.0.1:1".into(),
        path: "/contact".into(),
        ..Default::default()
    };
    shared.oob.register("tokmail".to_string(), None, base);
    let mail = |id| Interaction {
        id,
        at: 0,
        source: "127.0.0.1".into(),
        token: Some("tokmail".into()),
        detail: InteractionDetail::Smtp(SmtpInteraction::default()),
    };
    assert_eq!(match_oob_interactions(&shared, &[mail(1)]), 1);
    assert_eq!(
        match_oob_interactions(&shared, &[mail(2)]),
        0,
        "a second mail is not a second issue"
    );
    let issues = shared.issues.lock();
    let issue = issues
        .iter()
        .find(|i| i.name == "External service interaction (SMTP)")
        .expect("the SMTP interaction issue");
    assert_eq!(issue.sev, "high");
    assert_eq!(issue.confidence, "Certain");
    assert_eq!(issue.path, "/contact");
    drop(issues);
    assert!(
        !shared.oob.is_pending_empty(),
        "a plain payload is retired only after DNS and HTTP"
    );
}

/// Collaborator matching lives in the engine and needs no UI: a plain
/// external-interaction id raises one issue per interaction type and is
/// retired after DNS and HTTP; a kind-bound id (SMTP) raises its own
/// issue once; repeats and unknown ids raise nothing.
#[test]
fn oob_interactions_raise_issues_without_the_ui() {
    use webprobe_collab::collaborator::{
        DnsInteraction, HttpInteraction, Interaction, InteractionDetail, SmtpInteraction,
    };
    let shared = net::Shared::new();
    let base = ScanIssue {
        host: "127.0.0.1:1".into(),
        path: "/".into(),
        ..Default::default()
    };
    let smtp = ScanIssue {
        name: "SMTP header injection".into(),
        sev: "medium".into(),
        ..base.clone()
    };
    shared.oob.register("tokplain".to_string(), None, base);
    shared
        .oob
        .register("toksmtp".to_string(), Some("SMTP"), smtp);
    let it = |id, token: &str, detail| Interaction {
        id,
        at: 0,
        source: "127.0.0.1".into(),
        token: Some(token.into()),
        detail,
    };
    let dns = || {
        InteractionDetail::Dns(DnsInteraction {
            qname: "tokplain.oob.invalid".into(),
            qtype: 1,
            raw_query: Vec::new(),
        })
    };
    let http = || {
        InteractionDetail::Http(HttpInteraction {
            method: "GET".into(),
            target: "/".into(),
            ..Default::default()
        })
    };
    assert_eq!(
        match_oob_interactions(
            &shared,
            &[it(1, "tokplain", dns()), it(2, "unknown", dns())]
        ),
        1
    );
    assert_eq!(
        match_oob_interactions(&shared, &[it(1, "tokplain", dns())]),
        0,
        "a repeat raises nothing"
    );
    assert_eq!(
        match_oob_interactions(&shared, &[it(3, "toksmtp", http())]),
        0,
        "SMTP id ignores HTTP"
    );
    assert_eq!(
        match_oob_interactions(
            &shared,
            &[
                it(4, "tokplain", http()),
                it(
                    5,
                    "toksmtp",
                    InteractionDetail::Smtp(SmtpInteraction::default())
                )
            ]
        ),
        2
    );
    assert!(shared.oob.is_pending_empty(), "both ids retired");
    // OS command injection waits for a CNAME lookup (burp.Zing.ZR).
    let cmd = ScanIssue {
        name: "OS command injection".into(),
        ..ScanIssue::default()
    };
    shared
        .oob
        .register("tokcmd".to_string(), Some("CNAME"), cmd);
    let q = |qtype| {
        InteractionDetail::Dns(DnsInteraction {
            qname: "tokcmd.oob.invalid".into(),
            qtype,
            raw_query: Vec::new(),
        })
    };
    // An A lookup is not command execution: Burp reports it as External
    // service interaction (burp.Zfw7) and keeps waiting for the CNAME.
    assert_eq!(
        match_oob_interactions(&shared, &[it(6, "tokcmd", q(1))]),
        1,
        "an A lookup is an external interaction"
    );
    assert_eq!(
        match_oob_interactions(&shared, &[it(6, "tokcmd", q(1))]),
        0,
        "reported once"
    );
    assert_eq!(match_oob_interactions(&shared, &[it(7, "tokcmd", q(5))]), 1);
    // The same verdict from a public Collaborator (interactsh) report,
    // whose DNS query type arrives as a label.
    let cmd = ScanIssue {
        name: "OS command injection".into(),
        ..ScanIssue::default()
    };
    shared
        .oob
        .register("tokpub".to_string(), Some("CNAME"), cmd);
    let report = |qt: &str| {
        let r = webprobe_collab::interactsh::parse_interaction(&format!(r#"{{"protocol":"dns","unique-id":"tokpub","full-id":"tokpub","q-type":"{qt}","raw-request":"","remote-address":"192.0.2.1"}}"#)).unwrap();
        Interaction {
            id: 9,
            at: 0,
            source: r.remote_address.clone(),
            token: Some(r.unique_id.clone()),
            detail: webprobe_collab::collaborator::remote_detail(&r).unwrap(),
        }
    };
    assert_eq!(
        match_oob_interactions(&shared, &[report("A")]),
        1,
        "External service interaction (DNS)"
    );
    assert_eq!(match_oob_interactions(&shared, &[report("CNAME")]), 1);
    let names: Vec<String> = shared
        .issues
        .lock()
        .iter()
        .map(|i| i.name.clone())
        .collect();
    for n in [
        "External service interaction (DNS)",
        "External service interaction (HTTP)",
        "SMTP header injection",
        "OS command injection",
    ] {
        assert!(names.iter().any(|x| x == n), "{n} missing: {names:?}");
    }
}
use super::*;

/// Live parity run against the local lab (`/tmp/parity-lab/lab.py`):
/// `WB_LAB=127.0.0.1:8140 cargo test live_lab_scan -- --ignored`.
/// Writes every issue to /tmp/parity-lab/webprobe-issues.txt for
/// comparison with Burp's REST API scan of the same URLs.
#[test]
#[ignore]
fn live_lab_scan() {
    let lab = std::env::var("WB_LAB").unwrap_or_else(|_| "127.0.0.1:8140".into());
    let (lh, lp) = lab.split_once(':').unwrap();
    let port: u16 = lp.parse().unwrap();
    let reqs = [
        format!("GET /redirect?url=/home HTTP/1.1\r\nHost: {lab}\r\n\r\n"),
        format!("GET /file?name=about.txt HTTP/1.1\r\nHost: {lab}\r\n\r\n"),
        format!("GET /item?id=5 HTTP/1.1\r\nHost: {lab}\r\n\r\n"),
        format!("GET /user?name=bob HTTP/1.1\r\nHost: {lab}\r\n\r\n"),
        format!("GET /dir?q=smith HTTP/1.1\r\nHost: {lab}\r\n\r\n"),
        format!("GET /search?q=x HTTP/1.1\r\nHost: {lab}\r\n\r\n"),
        format!("GET /safe?q=x HTTP/1.1\r\nHost: {lab}\r\n\r\n"),
        format!("GET /tmpl?name=x HTTP/1.1\r\nHost: {lab}\r\n\r\n"),
        format!("GET /ssi?name=x HTTP/1.1\r\nHost: {lab}\r\n\r\n"),
        {
            // Content-Length must match the body exactly (it was 39 for a
            // 38-byte body, which only worked when a pipelined request
            // supplied the missing byte).
            let body = "<?xml version=\"1.0\"?><a><b>1</b></a>";
            format!(
                "POST /xml?v=1 HTTP/1.1\r\nHost: {lab}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        },
    ];
    let mut out = String::new();
    let only = std::env::var("WB_LAB_ONLY").ok();
    for raw in reqs {
        if only.as_deref().is_some_and(|o| !raw.contains(o)) {
            continue;
        }
        let shared = net::Shared::new();
        let parts = util::parse_http(raw.as_bytes());
        let path = parts
            .first
            .split_whitespace()
            .nth(1)
            .unwrap_or("/")
            .to_string();
        let entry = HistEntry {
            mime_memo: Default::default(),
            item_uuid: None,
            id: 1,
            ts: 0,
            method: parts
                .first
                .split_whitespace()
                .next()
                .unwrap_or("GET")
                .into(),
            host: lh.into(),
            port,
            https: false,
            path: path.clone(),
            status: "200".into(),
            resp_len: 0,
            req_raw: raw.clone().into_bytes().into(),
            resp_raw: None,
            note: None,
            highlight: None,
            audited: false,
            params: true,
            edited: false,
            orig_req: None,
            orig_resp: None,
            extension: String::new(),
            title: String::new(),
            cookies: String::new(),
            listener_port: 0,
            ip: String::new(),
            diffs: None,
            source: Default::default(),
            timing: None,
        };
        start_active_scan(shared.clone(), entry, &[], &[]);
        let t0 = std::time::Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(300));
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(300) {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        for i in shared.issues.lock().iter() {
            out.push_str(&format!(
                "{path}\t{}\t{}\t{}\n",
                i.sev, i.confidence, i.name
            ));
        }
        if std::env::var("WB_DEBUG").is_ok() {
            for ev in shared.events.lock().iter() {
                eprintln!("EVENT {path}: {ev}");
            }
        }
    }
    std::fs::write(
        std::env::var("WB_OUT").unwrap_or_else(|_| "/tmp/parity-lab/webprobe-issues.txt".into()),
        &out,
    )
    .unwrap();
    eprintln!("{out}");
}

#[test]
#[ignore]
fn live_send_timing() {
    let shared = net::Shared::new();
    for req in [
        "GET /rest/products/search?q=apple HTTP/1.1\r\nHost: 127.0.0.1:3001\r\nAccept: application/json\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
        "GET /rest/products/search?q=apple HTTP/1.1\r\nHost: 127.0.0.1:3001\r\n\r\n",
    ] {
        for _ in 0..2 {
            let t0 = std::time::Instant::now();
            let up = net::send_raw(&shared, "127.0.0.1", 3001, req.as_bytes());
            eprintln!(
                "TIMING {} ms len={:?} err={:?}",
                t0.elapsed().as_millis(),
                up.resp.as_ref().map(|r| r.len()),
                up.error
            );
        }
    }
}

/// Juice Shop coverage parity: crawl and audit from the start URL only,
/// exactly like Burp's "Crawl and Audit" scan task. Writes
/// /tmp/parity-juice/webprobe-crawl-issues.txt and -crawl-items.txt.
#[test]
#[ignore]
fn live_juice_crawl_scan() {
    let target = std::env::var("WB_JUICE").unwrap_or_else(|_| "127.0.0.1:3001".into());
    let shared = net::Shared::new();
    let dir = std::env::var("WB_OUT").unwrap_or_else(|_| "/tmp/parity-juice".into());
    crawl_and_audit(&shared, &[format!("http://{target}/")], false);
    let mut out = String::new();
    for i in shared.issues.lock().iter() {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            i.path, i.sev, i.confidence, i.name
        ));
    }
    std::fs::write(format!("{dir}/webprobe-crawl-issues.txt"), &out).unwrap();
    let items: String = shared
        .crawl
        .items
        .snapshot()
        .iter()
        .map(|e| {
            format!(
                "{} {} {} {}\n",
                e.status,
                e.method,
                e.path,
                crate::crawl::auditable(e)
            )
        })
        .collect();
    for ev in shared
        .events
        .lock()
        .iter()
        .filter(|e| e.contains("crawl") || e.contains("Crawl"))
    {
        eprintln!("EVENT {ev}");
    }
    std::fs::write(format!("{dir}/webprobe-crawl-items.txt"), &items).unwrap();
    eprintln!("{items}");
}

/// Juice Shop coverage parity: the paths Burp's REST scan audited
/// (/tmp/parity-juice/paths.txt, one per line), each fetched, passively
/// checked and actively scanned. Run with WB_JUICE=127.0.0.1:3001
/// wp-queue test live_juice_scan -- --include-ignored.
#[test]
#[ignore]
fn live_juice_scan() {
    let target = std::env::var("WB_JUICE").unwrap_or_else(|_| "127.0.0.1:3001".into());
    let (th, tp) = target.split_once(':').unwrap();
    let port: u16 = tp.parse().unwrap();
    let paths = std::fs::read_to_string(
        std::env::var("WB_PATHS").unwrap_or_else(|_| "/tmp/parity-juice/paths.txt".into()),
    )
    .unwrap();
    let mut out = String::new();
    for path in paths.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let shared = net::Shared::new();
        let raw = format!(
            "GET {path} HTTP/1.1\r\nHost: {target}\r\nAccept: */*\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
        );
        let resp = net::send_raw(&shared, th, port, raw.as_bytes()).resp;
        let mut entry = HistEntry {
            mime_memo: Default::default(),
            item_uuid: None,
            id: 1,
            ts: 0,
            method: "GET".into(),
            host: th.into(),
            port,
            https: false,
            path: path.to_string(),
            status: "200".into(),
            resp_len: 0,
            req_raw: raw.clone().into_bytes().into(),
            resp_raw: resp.map(Into::into),
            note: None,
            highlight: None,
            audited: false,
            params: path.contains('?'),
            edited: false,
            orig_req: None,
            orig_resp: None,
            extension: String::new(),
            title: String::new(),
            cookies: String::new(),
            listener_port: 0,
            ip: String::new(),
            diffs: None,
            source: Default::default(),
            timing: None,
        };
        entry.host = format!("{th}:{port}");
        let passive = passive_check(&entry);
        entry.host = th.into();
        add_passive_issues(&shared, passive);
        start_active_scan(shared.clone(), entry, &[], &[]);
        let t0 = std::time::Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(300));
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(300) {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        for i in shared.issues.lock().iter() {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                i.path, i.sev, i.confidence, i.name
            ));
        }
        if std::env::var("WB_DEBUG").is_ok() {
            for ev in shared.events.lock().iter() {
                eprintln!("EVENT {path}: {ev}");
            }
        }
    }
    std::fs::write(
        std::env::var("WB_OUT").unwrap_or_else(|_| "/tmp/parity-juice/webprobe-issues.txt".into()),
        &out,
    )
    .unwrap();
    eprintln!("{out}");
}

#[test]
fn header_injection_follows_burp_zwi() {
    // A redirect that copies the value into Location without filtering.
    let raw = |v: &str| {
        Some(
            format!("HTTP/1.1 302 Found\r\nLocation: /{v}\r\nContent-Length: 0\r\n\r\n")
                .into_bytes(),
        )
    };
    let hit = run_header_injection_check("home", raw).expect("CRLF reaches the headers");
    assert!(hit.payload.contains("\r\n"), "raw CRLF is tried first");
    // A server that strips CR and LF: never reported.
    let safe = |v: &str| {
        let v: String = v.chars().filter(|c| *c != '\r' && *c != '\n').collect();
        Some(
            format!("HTTP/1.1 302 Found\r\nLocation: /{v}\r\nContent-Length: 0\r\n\r\n")
                .into_bytes(),
        )
    };
    assert!(run_header_injection_check("home", safe).is_none());
    // Bare LF still splits a header for servers that accept it.
    let lf_only = |v: &str| {
        let v: String = v.chars().filter(|c| *c != '\r').collect();
        Some(
            format!("HTTP/1.1 302 Found\r\nLocation: /{v}\r\nContent-Length: 0\r\n\r\n")
                .into_bytes(),
        )
    };
    assert!(run_header_injection_check("home", lf_only).is_some());
    // Not reflected in any header: not applicable.
    assert!(
        run_header_injection_check("home", |_| Some(b"HTTP/1.1 200 OK\r\n\r\nhome".to_vec()))
            .is_none()
    );
}

#[test]
fn open_redirect_follows_burp_zuag() {
    let redirect = |loc: &str| {
        format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\n\r\n").into_bytes()
    };
    let ok = || b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
    // `/go?url=<value>` redirects wherever it is told.
    let hit = run_open_redirect_check("/home", ScanSpeed::Normal, |p| Some(redirect(p)))
        .expect("open redirect");
    assert!(
        hit.payload.starts_with("http://a") && hit.payload.ends_with("/a?/home"),
        "{}",
        hit.payload
    );
    // A site that only redirects within itself (prepends its origin): the
    // domain-suffix attack (ZG) does not apply because a path follows the host.
    let local = |p: &str| Some(redirect(&format!("https://shop.test/{p}")));
    assert!(run_open_redirect_check("home", ScanSpeed::Normal, local).is_none());
    // Value reflected right after the host: `.a<r>` changes the domain (ZG).
    let host_concat = |p: &str| Some(redirect(&format!("https://shop.test{p}")));
    let hit = run_open_redirect_check("", ScanSpeed::Normal, host_concat).unwrap();
    assert!(hit.payload.starts_with(".a"));
    // Not reflected into any redirect: not applicable.
    assert!(run_open_redirect_check("x", ScanSpeed::Normal, |_| Some(ok())).is_none());
    // Meta refresh and script sinks are redirect targets too.
    let meta = b"HTTP/1.1 200 OK\r\n\r\n<meta http-equiv=\"refresh\" content=\"0; url=http://evil.test/\">".to_vec();
    assert_eq!(
        crate::crawl::redirect_targets(&meta),
        vec!["http://evil.test/".to_string()]
    );
    assert!(js_redirect_at("<script>window.location.href = 'X", 32));
    assert!(!js_redirect_at("<script>var a = 'X", 17));
    assert_eq!(zw9s_encode("//a1/"), "%2f%2fa1%2f");
}

/// #1837: a value given to `location` itself redirects as `location.href`
/// does; the same text elsewhere does not.
#[test]
fn a_script_that_sets_location_is_an_open_redirect() {
    let found = |before: &str, after: &str| {
        run_open_redirect_check("home", ScanSpeed::Normal, |p| {
            Some(
                format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{before}{p}{after}")
                    .into_bytes(),
            )
        })
        .is_some()
    };
    for sink in [
        "window.location = \"",
        "window.location=\"",
        "location = \"",
        "document.location = \"",
        "top . location = \"",
        "window.top.location = \"",
        "location.replace(\"",
        "window.location.assign( \"",
        "go();location.replace(\"",
    ] {
        assert!(found(&format!("<script>{sink}"), "\")</script>"), "{sink}");
    }
    assert!(found("<button onclick=\"location='", "'\">Go</button>"));
    for (before, after) in [
        // A comparison, other names, a path under the site, a comment.
        ("<script>if (location == \"", "\") {}</script>"),
        ("<script>var userLocation = \"", "\";</script>"),
        ("<script>shop.location = \"", "\";</script>"),
        ("<script>x = {location: \"", "\"};</script>"),
        ("<script>location = \"/go/", "\";</script>"),
        ("<script>location.search = \"", "\";</script>"),
        ("<script>// location = \"", "\n</script>"),
        // Not a script at all.
        ("<div location=\"", "\"></div>"),
        ("<p>Set window.location = \"", "\" to go on.</p>"),
    ] {
        assert!(!found(before, after), "{before}");
    }
}

/// Minimal percent-decoder for the test server below.
pub(super) fn pct_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// End-to-end: the real active scan, over the wire, against a server
/// whose `file` parameter is a traversal sink. It returns passwd content
/// only when the decoded value really resolves to /etc/passwd (so the
/// passwdX control is clean), and the scan must report it.
#[test]
fn active_scan_reports_traversal_against_a_vulnerable_server() {
    crate::test_checks();
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = vec![0u8; 16384];
            let n = s.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
            let file = target
                .split_once("file=")
                .map(|(_, v)| pct_decode(v.split('&').next().unwrap_or("")))
                .unwrap_or_default();
            // A naive sink: strip a NUL suffix like old C runtimes, then
            // treat the result as a path relative to /var/www.
            let file = file.split(|b| *b == 0).next().unwrap_or(&[]).to_vec();
            let f = String::from_utf8_lossy(&file);
            let body = if f.ends_with("/etc/passwd") || f == "/etc/passwd" {
                "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\n".to_string()
            } else {
                "<html><body>no such page</body></html>".to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let shared = net::Shared::new();
    let req = format!("GET /read?file=about.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let entry = HistEntry {
        mime_memo: Default::default(),
        item_uuid: None,
        id: 1,
        ts: 0,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        https: false,
        path: "/read?file=about.txt".into(),
        status: "200".into(),
        resp_len: 0,
        req_raw: req.into_bytes().into(),
        resp_raw: None,
        note: None,
        highlight: None,
        audited: false,
        params: true,
        edited: false,
        orig_req: None,
        orig_resp: None,
        extension: "txt".into(),
        title: String::new(),
        cookies: String::new(),
        listener_port: 0,
        ip: String::new(),
        diffs: None,
        source: Default::default(),
        timing: None,
    };
    start_active_scan(shared.clone(), entry, &[], &[]);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(90) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(!shared.scan.is_busy(), "scan did not finish");
    let issues = shared.issues.lock();
    let trav: Vec<_> = issues
        .iter()
        .filter(|i| i.name == "File path traversal")
        .collect();
    assert_eq!(
        trav.len(),
        1,
        "issues: {:?}",
        issues.iter().map(|i| &i.name).collect::<Vec<_>>()
    );
    assert!(trav[0].detail.contains("/etc/passwd"), "{}", trav[0].detail);
}

/// #1806: the cookie jar keeps the session of an audit fresh and leaves the
/// cookie alone that a check has its payload in.
#[test]
fn a_payload_in_a_cookie_of_the_jar_is_sent() {
    crate::test_checks();
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let got = std::sync::Arc::new(webprobe_support::sync::Mutex::new(Vec::<String>::new()));
    let log = got.clone();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut buf = [0u8; 16384];
            let n = s.read(&mut buf).unwrap_or(0);
            let cookies = util::get_header(&util::parse_http(&buf[..n]).headers, "Cookie");
            let cookies = cookies.unwrap_or_default();
            let track = cookies.split("track=").nth(1).unwrap_or("").to_string();
            // The client-side desync probe, a POST, has a connection of its
            // own that takes no cookies from the jar.
            if buf.starts_with(b"GET ") {
                log.lock().push(cookies);
            }
            let page = format!("<html><body><p>{track}</p></body></html>");
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                page.len()
            );
        }
    });
    let shared = net::Shared::in_memory();
    for cookie in ["sid=fresh", "track=jar"] {
        let mut jar = shared.session.cookie_jar.lock();
        jar.set_cookie("127.0.0.1", "/", cookie, 0);
    }
    let mut e = entry("/page", false, "");
    e.method = "GET".into();
    e.host = "127.0.0.1".into();
    e.port = port;
    e.req_raw = format!(
        "GET /page HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: sid=stale; track=seen\r\n\r\n"
    )
    .into_bytes()
    .into();
    start_active_scan(shared.clone(), e, &[], &[]);
    let run = shared.scan.run();
    assert!(run.wait_idle(Some(std::time::Duration::from_secs(120))));
    let sent = got.lock().clone();
    let tracks: std::collections::BTreeSet<&str> = (sent.iter())
        .filter_map(|c| c.split("track=").nth(1))
        .collect();
    assert!(tracks.len() > 10 && tracks.contains("jar"), "{tracks:?}");
    // A payload can start with a `;` right after the value: no blank there.
    let stale: Vec<_> = (sent.iter())
        .filter(|c| c.contains("sid=stale; track="))
        .collect();
    assert!(stale.is_empty(), "the session is the jar's: {stale:?}");
    let names: Vec<String> = (shared.issues.lock().iter())
        .map(|i| i.name.clone())
        .collect();
    assert!(
        (names.iter()).any(|n| n.starts_with("Cross-site scripting (reflected)")),
        "{names:?}"
    );
}

#[test]
fn traversal_tables_match_burp_zscp() {
    // burp.Zscp.ZL has 27 rows; Zco6 has three filenames.
    assert_eq!(TRAVERSAL_PAYLOADS.len(), 27);
    // NORMAL, Unix, plain value: placement 0 FAST+NORMAL, placement 1
    // FAST appended, placement 2 NORMAL with NUL before the value.
    let c = traversal_candidates("abc", OS_UNIX, ScanSpeed::Normal);
    let deep = "../../../../../../../../../../../../../../../../etc/passwd";
    assert_eq!(
        c,
        vec![
            deep.to_string(),
            "/etc/passwd".into(),
            format!("abc{deep}"),
            format!("{deep}\u{0}abc")
        ]
    );
    // THOROUGH adds the encoded/overlong variants.
    assert!(traversal_candidates("abc", OS_UNIX, ScanSpeed::Thorough).len() > c.len());
    // burp.Zp3a.Zf: empty or path-like values escalate to THOROUGH.
    assert_eq!(traversal_speed(ScanSpeed::Normal, "abc"), ScanSpeed::Normal);
    assert_eq!(
        traversal_speed(ScanSpeed::Normal, "img/logo.png"),
        ScanSpeed::Thorough
    );
    assert_eq!(traversal_speed(ScanSpeed::Normal, ""), ScanSpeed::Thorough);
}

#[test]
fn file_markers_are_case_insensitive_and_baseline_suppressed() {
    let none = [false; 5];
    assert_eq!(
        file_marker_hits("root:x:0:0:root:/root:/bin/bash", OS_UNIX, &none),
        vec!["ROOT:"]
    );
    assert_eq!(
        file_marker_hits("[fonts]\n[extensions]", OS_WINDOWS, &none),
        vec!["[FONTS]", "[EXTENSIONS]"]
    );
    assert!(file_marker_hits("<html>404</html>", OS_UNIX, &none).is_empty());
    // A marker already in the baseline never counts (burp.Zw_c ctor).
    let sup = file_marker_baseline("Contact root: admin", OS_UNIX);
    assert!(file_marker_hits("root: admin", OS_UNIX, &sup).is_empty());
    assert_eq!(
        file_marker_hits("root: admin bin:x:1", OS_UNIX, &sup),
        vec!["BIN:"]
    );
}

#[test]
fn traversal_control_and_encoding_follow_burp() {
    assert_eq!(traversal_control("/etc/passwd"), "/etc/passwdX");
    assert_eq!(
        traversal_control("c:\\windows\\win.ini"),
        "c:\\windows\\win.iniX"
    );
    assert_eq!(traversal_control("nothing"), "nothingX");
    assert_eq!(encode_query_payload("\u{c0}\u{ae}x"), "%C0%AEx");
    assert_eq!(encode_query_payload("a\u{0}b"), "a%00b");
    assert_eq!(encode_query_payload("../%2e"), "../%2e");
    // Escapes stay, any other percent sign is data.
    assert_eq!(encode_query_payload("%u2215%%35c"), "%u2215%%35c");
    assert_eq!(
        encode_query_payload("%{7*7}<%= 7 %>100%"),
        "%25{7*7}<%25=%207%20%25>100%25"
    );
}

#[test]
fn traversal_check_requires_negative_control_and_escalates_to_shadow() {
    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n";
    // Vulnerable: only the real file name yields file content.
    let hit = run_traversal_check("abc", "<html>ok</html>", ScanSpeed::Normal, |p| {
        Some(if p.ends_with("/etc/passwd") {
            PASSWD.into()
        } else {
            "<html>ok</html>".into()
        })
    })
    .expect("passwd read must report");
    assert_eq!(hit.file, "/etc/passwd");
    assert_eq!(hit.markers, vec!["ROOT:"]);
    // Shadow escalation wins when it also confirms.
    let hit = run_traversal_check("abc", "", ScanSpeed::Normal, |p| {
        Some(
            if p.ends_with("/etc/passwd") || p.ends_with("/etc/shadow") {
                PASSWD.into()
            } else {
                String::new()
            },
        )
    })
    .unwrap();
    assert_eq!(hit.file, "/etc/shadow");
    // Same content for passwdX: the control rejects it.
    assert!(run_traversal_check("abc", "", ScanSpeed::Normal, |_| Some(PASSWD.into())).is_none());
    // Markers already on the baseline page: never reported.
    assert!(
        run_traversal_check("abc", PASSWD, ScanSpeed::Normal, |p| {
            Some(if p.contains("passwdX") {
                String::new()
            } else {
                PASSWD.into()
            })
        })
        .is_none()
    );
}

#[test]
fn link_manip_detects_reflected_url_target() {
    let href =
        |v: &str| Some(format!("HTTP/1.1 200 OK\r\n\r\n<a href=\"{v}\">next</a>").into_bytes());
    assert!(run_link_manip_check("/x", href).is_some());
    // A Location target counts (live 52685, lab /redirect: "echoed
    // unmodified within the response header Location").
    let loc = |v: &str| Some(format!("HTTP/1.1 302 Found\r\nLocation: {v}\r\n\r\n").into_bytes());
    assert!(run_link_manip_check("/x", loc).is_some());
    // A redirector that wants its own address at the start: the token is not
    // put behind a page of it, so nothing is reported.
    let answer = |allowed: bool, v: &str| {
        Some(if allowed {
            format!("HTTP/1.1 302 Found\r\nLocation: {v}\r\n\r\n").into_bytes()
        } else {
            format!("HTTP/1.1 406 Not Acceptable\r\n\r\nUnrecognized target URL for redirect: {v}")
                .into_bytes()
        })
    };
    let starts = |v: &str| answer(v.starts_with("https://github.com/x"), v);
    assert!(run_link_manip_check("https://github.com/x", starts).is_none());
    // One that only wants it somewhere in the address leads anywhere.
    let holds = |v: &str| answer(v.contains("https://github.com/x"), v);
    let hit = run_link_manip_check("https://github.com/x", holds).unwrap();
    assert!(
        hit.payload.ends_with("?a\nhttps://github.com/x"),
        "{}",
        hit.payload
    );
    // A bare site with a prefix check: a longer host passes it.
    let site = |v: &str| answer(v.starts_with("https://github.com"), v);
    let hit = run_link_manip_check("https://github.com", site).unwrap();
    assert!(hit.payload.starts_with("https://github.com") && hit.payload.len() > 18);
    let text = |v: &str| Some(format!("HTTP/1.1 200 OK\r\n\r\n<p>you said {v}</p>").into_bytes());
    assert!(run_link_manip_check("/x", text).is_none());
    assert!(run_link_manip_check("/x", |_| Some(b"HTTP/1.1 200 OK\r\n\r\nok".to_vec())).is_none());
}

#[test]
fn file_path_manip_variants_match_burp_zulm() {
    let (dir, valid, invalid) = file_path_variants("img/logo.png").unwrap();
    assert_eq!(dir, "img/");
    assert_eq!(valid[0], "img/./logo.png");
    assert_eq!(valid[1], "img/././logo.png");
    assert!(invalid[0].starts_with("img/..."));
    assert!(file_path_variants("noslash.txt").unwrap().0.is_empty());
}

#[test]
fn file_path_manip_detects_a_file_selector() {
    // A handler that serves <file> relative to a dir: valid paths hit the
    // real file, bogus ones 404. Burp differential must report.
    let serve = |p: &str| -> Option<Vec<u8>> {
        // Resolve "." segments; any other path maps to its literal segments.
        let resolved: Vec<&str> = p
            .split(['/', '\\'])
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        let body = if resolved == ["img", "logo.png"] {
            "PNG image data ".repeat(20)
        } else {
            "<h1>404 Not Found</h1>".to_string()
        };
        Some(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes(),
        )
    };
    let baseline = serve("img/logo.png").unwrap();
    assert!(
        run_file_path_manip_check(
            "img/logo.png",
            &baseline,
            webprobe_variations::Accuracy::Normal,
            serve
        )
        .is_some()
    );
    // A page that ignores the value: no report.
    let fixed = |_: &str| Some(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());
    assert!(
        run_file_path_manip_check(
            "img/logo.png",
            &fixed(""[..].as_ref()).unwrap(),
            webprobe_variations::Accuracy::Normal,
            fixed
        )
        .is_none()
    );
}

#[test]
fn known_file_follow_up_retrieves_only_with_a_clean_control() {
    // A server whose file parameter reads from disk: Web.config exists,
    // its X-suffixed sibling does not.
    let serve = |p: &str| -> Option<Vec<u8>> {
        Some(match p {
            "files/Web.config" => {
                b"<configuration><system.web><compilation/></system.web></configuration>".to_vec()
            }
            _ => Vec::new(),
        })
    };
    let hit = known_file_follow_up("files/page.html", b"<html>home</html>", serve).unwrap();
    assert_eq!(hit.file, "Web.config");
    assert_eq!(hit.payload, "files/Web.config");
    assert_eq!(hit.control, "files/Web.configX");
    assert_eq!(hit.marker, "<system.web");

    // .htaccess hits on any of its three markers (here AddHandler).
    let serve = |p: &str| -> Option<Vec<u8>> {
        Some(match p {
            "static/.htaccess" => b"AddHandler cgi-script .pl".to_vec(),
            _ => Vec::new(),
        })
    };
    let hit = known_file_follow_up("static/a.css", b"", serve).unwrap();
    assert_eq!(hit.file, ".htaccess");
    assert_eq!(hit.marker, "AddHandler");

    // The marker in the control too: the server shows it regardless of
    // the filename, so nothing was retrieved.
    let fixed = |_: &str| -> Option<Vec<u8>> { Some(b"<system.web>always</system.web>".to_vec()) };
    assert!(known_file_follow_up("a/b.txt", b"", fixed).is_none());

    // A control that errors out aborts the follow-up: no hit, not a
    // false confirm on an empty body.
    let flaky = |p: &str| -> Option<Vec<u8>> {
        if p.ends_with('X') {
            None
        } else if p == "web.config" {
            Some(b"<system.web>x</system.web>".to_vec())
        } else {
            Some(Vec::new())
        }
    };
    assert!(known_file_follow_up("page", b"", flaky).is_none());

    // One request without an answer, on a probe or a control, does not end
    // the search for the other files (#1837).
    for silent in ["Web.config", "Web.configX"] {
        let serve = |p: &str| -> Option<Vec<u8>> {
            (p != silent).then(|| match p {
                "Web.config" => b"<system.web>x</system.web>".to_vec(),
                "WEB-INF/web.xml" => b"<web-app><servlet/></web-app>".to_vec(),
                _ => Vec::new(),
            })
        };
        let hit = known_file_follow_up("page", b"", serve).expect(silent);
        assert_eq!(hit.payload, "WEB-INF/web.xml", "{silent}");
    }

    // The marker already on the baseline page: never reported.
    let serve = |p: &str| -> Option<Vec<u8>> {
        Some(if p == "web.config" {
            b"<system.web>x</system.web>".to_vec()
        } else {
            Vec::new()
        })
    };
    assert!(known_file_follow_up("page", b"<system.web>baseline</system.web>", serve).is_none());

    // A value with no directory part probes the known files at the root.
    let serve = |p: &str| -> Option<Vec<u8>> {
        Some(if p == "WEB-INF/web.xml" {
            b"<web-app><servlet/></web-app>".to_vec()
        } else {
            Vec::new()
        })
    };
    let hit = known_file_follow_up("page", b"", serve).unwrap();
    assert_eq!(hit.payload, "WEB-INF/web.xml");
}

#[test]
fn ssi_check_detects_processed_directives() {
    let (payload, _expected) = ssi_payload("abc0123456");
    assert!(payload.starts_with("<!--#set var="));
    assert!(payload.contains("#echo var="));
    let ssi = move |p: &str| {
        let mut vars = std::collections::HashMap::new();
        let re_set = regex::Regex::new("<!--#set var=\"([^\"]*)\" value=\"([^\"]*)\"-->").unwrap();
        for c in re_set.captures_iter(p) {
            vars.insert(c[1].to_string(), c[2].to_string());
        }
        let re_echo = regex::Regex::new("<!--#echo var=\"([^\"]*)\"-->").unwrap();
        let mut out = String::new();
        for c in re_echo.captures_iter(p) {
            out.push_str(vars.get(&c[1]).map(String::as_str).unwrap_or(""));
        }
        Some(format!("<html>{out}</html>"))
    };
    assert!(
        run_ssi_check("q", ssi)
            .expect("processed SSI must report")
            .payload
            .contains("#echo")
    );
    assert!(run_ssi_check("q", |p| Some(format!("<html>{p}</html>"))).is_none());
    assert!(run_ssi_check("q", |_| Some("<html>ok</html>".into())).is_none());
}

#[test]
fn ssti_check_detects_evaluation_not_echo() {
    // A template engine that evaluates {{N*N}} and ${...} expressions.
    let engine = |p: &str| -> Option<String> {
        let mut out = p.to_string();
        // {{a*b}}, {a*b}, #{a*b}, %{a*b}, [[a*b]], ${a*b}
        let re = regex::Regex::new(r"[{%#\[]{1,2}(\d+)\*'?(\d+)'?[}%#\]]{1,2}").unwrap();
        for c in re.captures_iter(p) {
            let (x, y): (i64, i64) = (c[1].parse().unwrap(), c[2].parse().unwrap());
            out = out.replace(&c[0], &(x * y).to_string());
        }
        out = out
            .replace("{*commentedout*}", "")
            .replace("{#commentedout#}", "");
        out = out
            .replace("${''.class}", "class java.lang.String")
            .replace("${os.arch}", "amd64")
            .replace("${file.separator}", "/");
        Some(out)
    };
    let hit = run_ssti_check("q", false, engine).expect("evaluation must report");
    assert!(!hit.payload.is_empty());
    // A page that echoes the payload literally is not evaluation.
    assert!(run_ssti_check("q", false, |p| Some(p.to_string())).is_none());
    // A page that ignores the parameter: nothing.
    assert!(run_ssti_check("q", false, |_| Some("<html>ok</html>".into())).is_none());
}

#[test]
fn ldap_payloads_and_applicability_match_burp() {
    assert_eq!(ldap_payload("*", 0), "*)(objectClass=*");
    assert_eq!(ldap_payload("*", 1), "*)(!(objectClass=*)");
    assert_eq!(ldap_payload("*", 2), "*)(!(!(objectClass=*))");
    assert_eq!(
        ldap_payload("*", 6),
        "*)(objectClass=*",
        "negation depth cycles mod 6"
    );
    assert!(ldap_applicable("john.doe@example.com"));
    assert!(!ldap_applicable("TRUE"));
    assert!(
        !ldap_applicable("a/b"),
        "slash is outside Burp's allowed set"
    );
    assert!(ldap_applicable("/x"), "the first char is not checked");
}

#[test]
fn ldap_check_detects_a_filter_sink() {
    // A directory search page: lists people when the injected filter
    // matches, an empty list otherwise. Even negation depth matches.
    let page = |found: bool| -> Vec<u8> {
        let body = if found {
            "<ul><li>alice</li><li>bob</li></ul>"
        } else {
            "<p>No results</p>"
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    };
    let baseline = page(true);
    let hit = run_ldap_check(
        "smith",
        &baseline,
        ScanSpeed::Normal,
        webprobe_variations::Accuracy::Normal,
        |p| {
            let negs = p.matches("!(").count();
            Some(page(negs % 2 == 0))
        },
    )
    .expect("filter sink must report");
    assert!(hit.positive.ends_with(")(objectClass=*"));
    assert!(hit.negative.ends_with(")(!(objectClass=*)"));
    // A page that ignores the parameter: never reported.
    assert!(
        run_ldap_check(
            "smith",
            &baseline,
            ScanSpeed::Normal,
            webprobe_variations::Accuracy::Normal,
            |_| Some(page(true))
        )
        .is_none()
    );
}

#[test]
fn header_manipulation_hit_checks_body_and_headers() {
    let headers = vec![("Server".to_string(), "nginx".to_string())];
    assert!(is_header_manipulation_hit(
        "user agent wb-fip-marker logged",
        &headers,
        "wb-fip-marker"
    ));
    assert!(is_header_manipulation_hit(
        "no body hit",
        &[("Via".to_string(), "wb-fip-marker".to_string())],
        "wb-fip-marker"
    ));
    assert!(!is_header_manipulation_hit(
        "nothing here",
        &headers,
        "wb-fip-marker"
    ));
}

#[test]
fn xxe_probe_matches_burp_zge7() {
    let body = "<?xml version=\"1.0\"?><root><a>1</a></root>";
    let (base, doc, points) = xxe_points(body);
    assert_eq!(points.len(), 1);
    assert_eq!(
        xxe_probe_at(&base, doc, points[0], "xxeabcde", 1),
        "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxeabcde SYSTEM \"file:///etc/passwd\"> ]><root><a>1&xxeabcde;</a></root>"
    );
    assert!(xxe_probe_at(&base, doc, points[0], "e", 3).contains("file:///etc/passwdX"));
    // burp.Zmku.ZY: the prolog is only skipped when the body starts with
    // <?xml (after whitespace); a stray ?> elsewhere is ignored.
    assert_eq!(xml_doc_start("  <?xml version=\"1.0\"?><r/>"), 23);
    assert_eq!(xml_doc_start("<r><a>x?></a></r>"), 0);
    // Leaf element values only, empty values included, attributes not.
    assert_eq!(
        xml_value_points("<r id=\"9\"><a>1</a><b></b><c x=\"y\"/></r>", 0, 10).len(),
        2
    );
    // burp.Zmku.ZW: no element value -> <data></data> at the doc start.
    let (base, doc, points) = xxe_points("<root/>");
    assert_eq!(base, "<data></data><root/>");
    assert_eq!(
        xxe_probe_at(&base, doc, points[0], "e", 1),
        "<!DOCTYPE foo [<!ENTITY e SYSTEM \"file:///etc/passwd\"> ]><data>&e;</data><root/>"
    );
    // Confirmed only when the X control stays clean.
    let hit = run_xxe_check(body, "", "xxeabcde", |b| {
        Some(if b.contains("file:///etc/passwd\"") {
            "root:x:0:0".into()
        } else {
            String::new()
        })
    })
    .unwrap();
    assert_eq!(hit.file, "/etc/passwd");
    assert!(run_xxe_check(body, "", "xxeabcde", |_| Some("root:x:0:0".into())).is_none());
    // The second element value is probed when the first does not hit.
    let two = "<r><a>1</a><b>2</b></r>";
    let hit = run_xxe_check(two, "", "e", |b| {
        Some(if b.contains("2&e;") && b.contains("passwd\"") {
            "root:x:0:0".into()
        } else {
            String::new()
        })
    });
    assert!(hit.is_some());
}

/// #1837: a document keeps its one DOCTYPE: the probe's entity joins the
/// declarations it has, or becomes them. A second DOCTYPE is not
/// well-formed, and the parser would refuse the probe before reading it.
#[test]
fn xxe_probe_joins_the_doctype_the_document_has() {
    let probe = |body: &str| {
        let (base, doc, points) = xxe_points(body);
        assert_eq!(points.len(), 1, "{body}");
        xxe_probe_at(&base, doc, points[0], "e", 1)
    };
    // Declarations of its own, with every place a bracket can hide.
    assert_eq!(
        probe(
            "<?xml version=\"1.0\"?>\n<!-- <!DOCTYPE x> -->\n<!DOCTYPE r [\n<!-- it's ]> --><!ENTITY co \"<b>]></b>\">\n]>\n<r><a>&co;1</a></r>"
        ),
        "<?xml version=\"1.0\"?>\n<!-- <!DOCTYPE x> -->\n<!DOCTYPE r [<!ENTITY e SYSTEM \"file:///etc/passwd\">\n<!-- it's ]> --><!ENTITY co \"<b>]></b>\">\n]>\n<r><a>&co;1&e;</a></r>"
    );
    // An external DTD only.
    assert_eq!(
        probe("<!DOCTYPE r SYSTEM \"http://h/a>b.dtd\"><r>1</r>"),
        "<!DOCTYPE r SYSTEM \"http://h/a>b.dtd\" [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><r>1&e;</r>"
    );
    // No element value: the added element follows the DOCTYPE.
    assert_eq!(
        probe("<!DOCTYPE data>"),
        "<!DOCTYPE data [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><data>&e;</data>"
    );
    // An unfinished one is text the check knows nothing about.
    assert!(probe("<!DOCTYPE r [<r>1</r>").starts_with("<!DOCTYPE foo ["));

    let (base, doc, points) = xxe_points("<!DOCTYPE r [<!ELEMENT r ANY>]><r>1</r>");
    assert_eq!(
        expansion_probe_at(&base, doc, points[0], "ab", "SEED", 1),
        "<!DOCTYPE r [<!ENTITY ab0 \"SEED\"><!ENTITY ab1 \"&ab0;&ab0;\"><!ELEMENT r ANY>]><r>1&ab1;</r>"
    );
}

/// #1837: no answer to the negative control is no evidence. It is asked for
/// once more; without an answer nothing is reported.
#[test]
fn a_file_read_needs_an_answer_to_its_control() {
    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n";
    // The first `lost` controls get no answer, later ones `control`.
    let answers = |lost: usize, control: &'static str| {
        let mut controls = 0;
        move |p: &str| {
            if p.contains("passwdX") || p.contains("shadowX") {
                controls += 1;
                return (controls > lost).then(|| control.to_string());
            }
            Some(if p.contains("passwd") {
                PASSWD.into()
            } else {
                String::new()
            })
        }
    };
    let xml = "<r><a>1</a></r>";
    for (lost, control, reported) in [
        (usize::MAX, "", false),
        (1, PASSWD, false),
        (1, "no such file", true),
        (0, "no such file", true),
    ] {
        let hit = run_traversal_check("abc", "", ScanSpeed::Fast, answers(lost, control));
        assert_eq!(hit.is_some(), reported, "traversal: {lost} {control:?}");
        let hit = run_xxe_check(xml, "", "e", answers(lost, control));
        assert_eq!(hit.is_some(), reported, "XXE: {lost} {control:?}");
    }
}

#[test]
fn sql_error_check_follows_burp_ze() {
    let quotes = |p: &str| p.chars().rev().take_while(|c| *c == '\'').count();
    // A MySQL sink: odd quote counts break the statement.
    let mysql = |p: &str| {
        Some(if quotes(p) % 2 == 1 {
            "You have an error in your SQL syntax near ''".to_string()
        } else {
            "ok".to_string()
        })
    };
    let hit = run_sql_error_check("5", "ok", ScanSpeed::Normal, mysql).unwrap();
    assert_eq!((hit.database, hit.confirmed), ("MySQL", true));
    assert_eq!(hit.payload, "5'");
    // The error already on the baseline page: nothing.
    assert!(
        run_sql_error_check(
            "5",
            "You have an error in your SQL syntax",
            ScanSpeed::Normal,
            mysql
        )
        .is_none()
    );
    // Generic SQLException needs the full alternation.
    assert!(
        run_sql_error_check("5", "", ScanSpeed::Normal, |_| Some(
            "java.sql.SQLException".to_string()
        ))
        .is_none()
    );
    let generic_alt = |p: &str| {
        Some(if quotes(p) % 2 == 1 {
            "SQLException".to_string()
        } else {
            String::new()
        })
    };
    assert_eq!(
        run_sql_error_check("5", "", ScanSpeed::Normal, generic_alt)
            .unwrap()
            .database,
        "Generic"
    );
    // No database signature, but a 500 page saying "Error" on odd quote
    // counts (Burp: "general error message").
    let failing = |message: &'static str| {
        move |p: &str| {
            Some(if quotes(p) % 2 == 1 {
                format!("HTTP/1.1 500 Internal Server Error\r\n\r\n<title>{message}</title>")
            } else {
                "HTTP/1.1 200 OK\r\n\r\n{\"status\":\"success\",\"data\":[]}".to_string()
            })
        }
    };
    let base = "HTTP/1.1 200 OK\r\n\r\n{\"status\":\"success\",\"data\":[1]}";
    let unnamed = failing("Error: the query failed");
    let hit =
        run_sql_error_check("apple", base, ScanSpeed::Normal, unnamed).expect("general error");
    assert_eq!((hit.database, hit.confirmed), ("General", true));
    // Juice Shop's sink says which database it is.
    let sqlite = failing("Error: SQLITE_ERROR: near \"'%'\": syntax error");
    let hit = run_sql_error_check("apple", base, ScanSpeed::Normal, sqlite).expect("SQLite");
    assert_eq!((hit.database, hit.confirmed), ("SQLite", true));
    // A page that always errors is not an injection.
    assert!(
        run_sql_error_check("apple", base, ScanSpeed::Normal, |_| Some(
            "HTTP/1.1 500 X\r\n\r\nerror".to_string()
        ))
        .is_none()
    );
}

/// A statement can take what a single quote does: one that has the value twice
/// (the search of Juice Shop), or in double quotes.
#[test]
fn an_sql_error_is_found_where_a_single_quote_goes_unnoticed() {
    let base = "HTTP/1.1 200 OK\r\n\r\n[]";
    let failed = "HTTP/1.1 500 Internal Server Error\r\n\r\nSQLITE_ERROR: near \"(\": syntax error";
    let answer = |fails: bool| Some(if fails { failed } else { base }.to_string());
    let count = |p: &str, c: char| p.chars().filter(|x| *x == c).count();
    let twice = |p: &str| answer(count(p, '\'') % 2 == 1 && p.contains('('));
    let hit = run_sql_error_check("", base, ScanSpeed::Normal, twice).expect("a database error");
    assert_eq!((hit.database, hit.confirmed), ("SQLite", true));
    assert_eq!(hit.payload, "'(");
    assert!(hit.gone().contains("bracket"));
    let double = |p: &str| answer(count(p, '"') % 2 == 1);
    let hit = run_sql_error_check("5", base, ScanSpeed::Normal, double).expect("a database error");
    assert_eq!(
        (hit.payload.as_str(), hit.said[0]),
        ("5\"", "A double quote was")
    );
    // An application that fails on brackets or quotes of any number, and one
    // whose own message says "error", have no such statement.
    assert!(
        run_sql_error_check("5", base, ScanSpeed::Normal, |p| answer(p.contains('('))).is_none()
    );
    let own = |p: &str| {
        let bad = count(p, '"') % 2 == 1;
        Some(
            if bad {
                "HTTP/1.1 400 Bad\r\n\r\nerror"
            } else {
                base
            }
            .to_string(),
        )
    };
    assert!(run_sql_error_check("5", base, ScanSpeed::Normal, own).is_none());
}

#[test]
fn sql_boolean_payloads_match_burp_zguq() {
    let mut g = SqlBoolGen::new(SqlBoolShape::Or, "'");
    assert_eq!(g.positive_with(12345678, 1234), "12345678' or '1234'='1234");
    assert_eq!(
        g.negative_with(12345678, 2000, 3),
        "12345678' or '2000'='2003"
    );
    assert_eq!(
        g.negative_with(12345678, 2000, 3),
        "12345678' or '2000'='2000'",
        "every 4th negative, quoted"
    );
    let mut u = SqlBoolGen::new(SqlBoolShape::OrComment, "");
    assert_eq!(
        u.positive_with(1, 1234),
        "1 or 1234=01234-- ",
        "first unquoted positive uses 0n"
    );
    assert_eq!(u.positive_with(1, 1234), "1 or 1234=1234-- ");
    let mut a = SqlBoolGen::new(SqlBoolShape::And, "'");
    assert_eq!(a.positive_with(9, 5555), "' and '5555'='5555");
    let mut c = SqlBoolGen::new(SqlBoolShape::AndComment, "");
    c.negative_with(9, 1500, 2);
    assert_eq!(
        c.negative_with(9, 1500, 2),
        " and 1500=15000-- ",
        "every 4th negative, unquoted"
    );
}

#[test]
fn sql_boolean_check_detects_a_quoted_sink() {
    // `SELECT .. WHERE name = '<value>'`: a tautology after a closed
    // quote returns every row, a contradiction returns none.
    let page = |rows: usize| -> Vec<u8> {
        let body = format!("<table>{}</table>", "<tr><td>row</td></tr>".repeat(rows));
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    };
    let baseline = page(1);
    let sink = |p: &str| -> Option<Vec<u8>> {
        // The server appends the closing quote of `name = '<value>'`.
        let commented = p.ends_with("-- ");
        let full = if commented {
            p.trim_end_matches("-- ").to_string()
        } else {
            format!("{p}'")
        };
        let tail = full
            .split_once("' ")
            .map(|(_, t)| t.to_string())
            .unwrap_or_default();
        let Some((l, r)) = tail.rsplit_once('=') else {
            return Some(page(1));
        };
        let lit = |x: &str| -> Option<String> {
            let x = x.trim();
            match x.strip_prefix('\'').and_then(|y| y.strip_suffix('\'')) {
                Some(inner) if inner.contains('\'') => None, // unbalanced: syntax error
                Some(inner) => Some(inner.to_string()),
                None if x.contains('\'') => None,
                None => x.parse::<i64>().ok().map(|n| n.to_string()),
            }
        };
        let l = l.rsplit(' ').next().unwrap_or("");
        let rows = match (lit(l), lit(r)) {
            (Some(a), Some(b)) => {
                let t = a == b
                    || a.parse::<i64>()
                        .ok()
                        .zip(b.parse::<i64>().ok())
                        .is_some_and(|(x, y)| x == y);
                match (tail.starts_with("or"), t) {
                    (true, true) => 5,
                    (true, false) => 1,
                    (false, true) => 1,
                    (false, false) => 0,
                }
            }
            _ => 0, // syntax error page
        };
        Some(page(rows))
    };
    let hit = run_sql_boolean_check(
        "bob",
        &baseline,
        ScanSpeed::Normal,
        webprobe_variations::Accuracy::Normal,
        sink,
    )
    .expect("quoted sink must report");
    assert!(hit.positive.starts_with("bob"));
    // An insensitive page never reports.
    assert!(
        run_sql_boolean_check(
            "bob",
            &baseline,
            ScanSpeed::Normal,
            webprobe_variations::Accuracy::Normal,
            |_| Some(page(1))
        )
        .is_none()
    );
}

#[test]
fn reflected_dom_requires_script_data_or_attribute_context() {
    const C: &str = "wb001dom";
    // Script data context: the canary lands inside an existing script block.
    assert!(is_reflected_dom_hit(
        "<html><script>var q=\"wb001dom\";</script></html>",
        C
    ));
    // Attribute-value context inside a tag.
    assert!(is_reflected_dom_hit(
        "<img src=\"/logo.png\" alt=\"wb001dom\">",
        C
    ));
    assert!(is_reflected_dom_hit(
        "<a href='/page/wb001dom/view'>x</a>",
        C
    ));
    // Bare text-node reflection is not a DOM-sink context.
    assert!(!is_reflected_dom_hit("<div>hello wb001dom world</div>", C));
    // A quoted attribute before the canary does not make the text a value.
    assert!(!is_reflected_dom_hit("<div class=\"a\">wb001dom</div>", C));
    // A numeric entity reflection is a different string: no hit.
    assert!(!is_reflected_dom_hit("<div>&#119;&#98;001dom</div>", C));
    // Canary absent: no hit.
    assert!(!is_reflected_dom_hit(
        "<script>var q=\"other\";</script>",
        C
    ));
    // Unclosed script tag: no region, no hit.
    assert!(!is_reflected_dom_hit("<script>var q=\"wb001dom\"", C));
    // Case-insensitive tag matching still finds script data.
    assert!(is_reflected_dom_hit(
        "<SCRIPT>var q=\"wb001dom\";</SCRIPT>",
        C
    ));
}

#[test]
fn stored_echo_classifies_xss_dom_and_plain_input() {
    const M: &str = "wb000xss";
    // The persisted script-tag payload is the strongest signal.
    assert_eq!(
        stored_echo_hit("<ul><script>wb000xss</script></ul>", M),
        Some("xss")
    );
    // A dom canary landing in an attribute of a later page.
    assert_eq!(
        stored_echo_hit("<div title=\"wb001dom\">n</div>", "wb001dom"),
        Some("dom")
    );
    // A plain echo of the marker anywhere is stored input.
    assert_eq!(stored_echo_hit("<p>thanks wb000xss</p>", M), Some("input"));
    // Nothing survived: no signal.
    assert_eq!(stored_echo_hit("<p>ordinary page</p>", M), None);
    // Escaped echo of the script tag does not count as stored XSS.
    assert_eq!(
        stored_echo_hit("<p>&lt;script&gt;wb000xss&lt;/script&gt;</p>", M),
        Some("input")
    );
}

#[test]
fn server_level_checks_trace_and_options() {
    // TRACE: a 200 that echoes the request line and headers back.
    assert!(is_trace_hit(
        "200",
        "TRACE /index.html HTTP/1.1\r\nHost: h\r\n\r\n",
        "/index.html"
    ));
    // A plain 200 page is not an echo.
    assert!(!is_trace_hit("200", "<html>ok</html>", "/index.html"));
    // 405 with an echo-less body: not a hit.
    assert!(!is_trace_hit(
        "405",
        "TRACE /index.html HTTP/1.1\r\nHost: h",
        "/index.html"
    ));
    // OPTIONS: only 2xx with risky methods in Allow counts.
    assert_eq!(
        risky_methods_allowed("200", Some("GET, POST, PUT, DELETE")),
        vec!["PUT", "DELETE"]
    );
    assert_eq!(
        risky_methods_allowed("200", Some("get, put")),
        vec!["PUT"],
        "case-insensitive"
    );
    assert_eq!(
        risky_methods_allowed("200", Some("GET, POST")),
        Vec::<String>::new()
    );
    assert_eq!(
        risky_methods_allowed("405", Some("PUT")),
        Vec::<String>::new(),
        "non-2xx never counts"
    );
    assert_eq!(
        risky_methods_allowed("200", None),
        Vec::<String>::new(),
        "no Allow header"
    );
}

/// Live end to end (network; `cargo test live_smtp_injection -- --ignored`):
/// a real scan against a local "contact form" that builds mail headers
/// from the `email` parameter and relays any injected BCC to the
/// recipient domain's SMTP server. The public Collaborator (interactsh)
/// must then report an SMTP interaction for the payload id, of kind SMTP.
#[test]
#[ignore]
fn live_smtp_injection_end_to_end() {
    use std::io::{Read, Write};
    let mut collab = webprobe_collab::collaborator::CollaboratorState::new();
    let server = collab
        .start_remote(
            webprobe_collab::interactsh::DEFAULT_SERVERS[0],
            &webprobe_upstream::upstream::UpstreamConfig::default(),
        )
        .expect("register");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = vec![0u8; 16384];
            let n = s.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
            let email = target
                .split_once("email=")
                .map(|(_, v)| {
                    String::from_utf8_lossy(&pct_decode(v.split('&').next().unwrap_or("")))
                        .into_owned()
                })
                .unwrap_or_default();
            // The vulnerable mailer: header lines come from user input.
            for line in email.split("\r\n") {
                if let Some(rcpt) = line.strip_prefix("BCC:") {
                    let domain = rcpt.rsplit('@').next().unwrap_or("");
                    if let Ok(mut m) = std::net::TcpStream::connect((domain, 25)) {
                        m.set_read_timeout(Some(std::time::Duration::from_secs(10)))
                            .ok();
                        let mut b = [0u8; 512];
                        for cmd in [
                            "".to_string(),
                            "EHLO shop.test\r\n".into(),
                            "MAIL FROM:<shop@shop.test>\r\n".into(),
                            format!("RCPT TO:<{rcpt}>\r\n"),
                            "DATA\r\n".into(),
                            "Subject: hi\r\n\r\nthanks\r\n.\r\n".into(),
                            "QUIT\r\n".into(),
                        ] {
                            if !cmd.is_empty() {
                                let _ = m.write_all(cmd.as_bytes());
                            }
                            let _ = m.read(&mut b);
                        }
                    }
                }
            }
            let body = "<html>thanks</html>";
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    let shared = net::Shared::new();
    let path = "/contact?email=a@b.c";
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let entry = HistEntry {
        mime_memo: Default::default(),
        item_uuid: None,
        id: 1,
        ts: 0,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        https: false,
        path: path.into(),
        status: "200".into(),
        resp_len: 0,
        req_raw: req.into_bytes().into(),
        resp_raw: None,
        note: None,
        highlight: None,
        audited: false,
        params: true,
        edited: false,
        orig_req: None,
        orig_resp: None,
        extension: String::new(),
        title: String::new(),
        cookies: String::new(),
        listener_port: 0,
        ip: String::new(),
        diffs: None,
        source: Default::default(),
        timing: None,
    };
    let a = collab.generate_payload();
    let b = collab.generate_payload();
    assert!(a.dns_name.ends_with(&server));
    let plan = vec![SmtpOob {
        param: "email".into(),
        simple: (a.token.clone(), a.dns_name),
        enclosed: (b.token.clone(), b.dns_name),
    }];
    start_active_scan(shared.clone(), entry, &[], &plan);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(120) {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let pending: Vec<_> = shared
        .oob
        .pending()
        .iter()
        .map(|(t, k, _)| (t.clone(), *k))
        .collect();
    assert!(
        pending.contains(&(a.token.clone(), Some("SMTP"))),
        "pending: {pending:?}"
    );
    let mut hit = false;
    for _ in 0..15 {
        std::thread::sleep(std::time::Duration::from_secs(3));
        hit = collab.interactions().iter().any(|i| {
            i.kind() == webprobe_collab::collaborator::InteractionKind::Smtp
                && i.token.as_deref() == Some(a.token.as_str())
        });
        if hit {
            break;
        }
    }
    collab.stop_remote();
    assert!(
        hit,
        "no SMTP interaction for {}: {:?}",
        a.token,
        collab
            .interactions()
            .iter()
            .map(|i| (i.kind().label(), i.token.clone()))
            .collect::<Vec<_>>()
    );
}

#[test]
fn smtp_payload_matches_burp_zrok() {
    assert_eq!(
        smtp_payload("a@b.c", false, "id1.oast.pro", "xyz", "q"),
        "a@b.c\r\nBCC:user@id1.oast.pro\r\nxyz: q"
    );
    assert_eq!(
        smtp_payload("a@b.c", true, "id2.oast.pro", "xyz", "q"),
        "a@b.c>\r\nBCC:user@id2.oast.pro\r\nxyz: q"
    );
    // On the wire the CR/LF are percent-encoded in the query value.
    assert!(
        encode_query_payload(&smtp_payload("v", false, "h", "abc", "d"))
            .contains("%0D%0ABCC:user@h%0D%0A")
    );
}

#[test]
fn csrf_token_names_follow_the_jar_tables() {
    // Exact names from burp.Zhq6 / burp.Zg8w (all with a realistic value,
    // since Zg8w.Zi gates on the VALUE being >= 6 characters).
    for n in [
        "authenticity_token",
        "csrfmiddlewaretoken",
        "csrf_token",
        "xsrf_token",
        "_csrf",
        "__RequestVerificationToken",
    ] {
        assert!(
            is_csrf_token_param(n, "aa1122334455"),
            "{n} must be a token name"
        );
    }
    // Substring families (burp.Zg8w.ZY/ZI).
    for n in [
        "user_csrf",
        "XSRF-TOKEN",
        "gaAuthnNonce",
        "antiforgeryfield",
        "SynchronizerToken",
    ] {
        assert!(
            is_csrf_token_param(n, "aa1122334455"),
            "{n} must match a token-name family"
        );
    }
    // Short VALUES are excluded by the same guard Burp applies
    // (burp.Zg8w.Zi: name value length < 6 is never a token).
    assert!(
        !is_csrf_token_param("csrf_token", "abc"),
        "short token value is not a token"
    );
    assert!(
        !is_csrf_token_param("csrf_token", ""),
        "empty value is not a token"
    );
    // Ordinary parameters must never be stripped.
    for n in ["email", "password", "q", "username"] {
        assert!(
            !is_csrf_token_param(n, "someone@example.com"),
            "{n} must not be a token"
        );
    }
}

#[test]
fn csrf_applicability_matches_zm9o() {
    let ct = [(
        "Content-Type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )];
    let with_x = [("X-Requested-With".to_string(), "XMLHttpRequest".to_string())];
    // POST + form body + no custom header: applicable.
    assert!(csrf_applicable(
        "POST",
        "application/x-www-form-urlencoded",
        &ct
    ));
    // GET can never be CSRF-able by a form post.
    assert!(!csrf_applicable(
        "GET",
        "application/x-www-form-urlencoded",
        &ct
    ));
    // JSON / multipart bodies: multipart is allowed, JSON is not.
    assert!(csrf_applicable(
        "POST",
        "multipart/form-data; boundary=x",
        &ct
    ));
    assert!(!csrf_applicable("POST", "application/json", &ct));
    // Any x-* header other than x-requested-with pre-flights the request.
    assert!(csrf_applicable(
        "POST",
        "application/x-www-form-urlencoded",
        &with_x
    ));
    let with_custom = [
        (
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        ),
        ("X-Custom".to_string(), "1".to_string()),
    ];
    assert!(!csrf_applicable(
        "POST",
        "application/x-www-form-urlencoded",
        &with_custom
    ));
    // No Content-Type at all is still a plain form post.
    assert!(csrf_applicable("POST", "", &[]));
}

#[test]
fn strip_csrf_params_removes_only_tokens() {
    let (kept, removed) =
        strip_csrf_params("email=a%40b.c&authenticity_token=abc123&name=bob&csrf_token=deadbeef00");
    assert_eq!(removed, vec!["authenticity_token", "csrf_token"]);
    assert_eq!(kept, "email=a%40b.c&name=bob");
    // A token-named field with a value shorter than 6 characters is an
    // ordinary field, not a token (burp.Zg8w.Zi guards on the value).
    let (kept3, removed3) = strip_csrf_params("csrf_token=zzz&email=a");
    assert!(
        removed3.is_empty(),
        "short token value must not be stripped"
    );
    assert_eq!(kept3, "csrf_token=zzz&email=a");
    // No token present: the probe must not run.
    let (kept2, removed2) = strip_csrf_params("email=a&password=b");
    assert!(removed2.is_empty(), "no token means no probe");
    assert_eq!(kept2, "email=a&password=b");
}

#[test]
fn blank_csrf_params_keeps_names_and_empties_values() {
    // Variant 2 keeps every field, only blanking token values (Zwfm:
    // "the request is successful if these parameters are assigned empty
    // values").
    let (body, names) =
        blank_csrf_params("email=a%40b.c&authenticity_token=abc123&name=bob&csrf_token=deadbeef00");
    assert_eq!(names, vec!["authenticity_token", "csrf_token"]);
    assert_eq!(
        body,
        "email=a%40b.c&authenticity_token=&name=bob&csrf_token="
    );
    // No token: nothing blanked, body untouched.
    let (body2, names2) = blank_csrf_params("email=a&password=b");
    assert!(names2.is_empty());
    assert_eq!(body2, "email=a&password=b");
}

#[test]
fn form_token_value_reads_both_attribute_orders() {
    let html = r#"<form method="post">
            <input type="hidden" name="authenticity_token" value="tok-123456">
            <input type="text" name="email">
        </form>"#;
    assert_eq!(
        form_token_value(html, "authenticity_token").as_deref(),
        Some("tok-123456")
    );
    // value= before name= is also valid HTML.
    let html2 = r#"<input value="7f3d99aa00" type="hidden" name="csrf_token">"#;
    assert_eq!(
        form_token_value(html2, "csrf_token").as_deref(),
        Some("7f3d99aa00")
    );
    // Single-quoted attributes and no-quoted values.
    let html3 = "<input type=hidden name=csrf_token value='q9w8e7r6t5'>";
    assert_eq!(
        form_token_value(html3, "csrf_token").as_deref(),
        Some("q9w8e7r6t5")
    );
    // A name that merely contains the target must not match (regex is
    // anchored to the whole quoted attribute value).
    assert_eq!(form_token_value(html, "csrf_token"), None);
    assert_eq!(
        form_token_value("<p>nothing</p>", "authenticity_token"),
        None
    );
}

#[test]
fn redirect_path_comparison_separates_login_bounces() {
    // A login URL that carries the original path in `next=` is still a
    // rejection — this is exactly what a keyword test gets wrong.
    assert!(!redirect_stays_on_path(
        "https://h/login?next=/account",
        "/account"
    ));
    assert_eq!(location_path("https://h/login?next=/account"), "/login");
    // A redirect that continues below the requested path is acceptance.
    assert!(redirect_stays_on_path("https://h/account/done", "/account"));
    // Exact same path.
    assert!(redirect_stays_on_path("/account", "/account"));
    // Scheme-relative and bare paths.
    assert!(!redirect_stays_on_path("//h/login", "/account"));
    assert!(!redirect_stays_on_path("/signin", "/account"));
    // A path that merely shares a prefix ("/accounts") is NOT the same
    // resource, and must not be treated as a continuation.
    assert!(!redirect_stays_on_path("/accounts", "/account"));
    // No Location: nothing to judge.
    assert!(redirect_stays_on_path("", "/account"));
}

#[test]
fn csrf_hit_needs_a_successful_replay() {
    // Token stripped and the server still accepts: vulnerable.
    assert!(is_csrf_hit("200 OK", "200 OK", "", "/account"));
    assert!(is_csrf_hit("302 Found", "204 No Content", "", "/account"));
    // The baseline already failed: Burp skips these (Zg8u.ZN).
    assert!(!is_csrf_hit("403 Forbidden", "200 OK", "", "/account"));
    // The stripped replay was rejected.
    assert!(!is_csrf_hit("200 OK", "403 Forbidden", "", "/account"));
    assert!(!is_csrf_hit(
        "200 OK",
        "500 Internal Server Error",
        "",
        "/account"
    ));
    // Bounced to a login page instead of being accepted.
    assert!(!is_csrf_hit(
        "200 OK",
        "302 Found",
        "https://h/login?next=/account",
        "/account"
    ));
    // A redirect that stays on the requested path is still an acceptance.
    assert!(is_csrf_hit(
        "200 OK",
        "302 Found",
        "https://h/account/done",
        "/account"
    ));
}

const CLEAN_HEADERS: &[(&str, &str)] = &[
    ("Content-Type", "text/html; charset=utf-8"),
    ("Strict-Transport-Security", "max-age=31536000"),
    (
        "Content-Security-Policy",
        "default-src 'self'; frame-ancestors 'none'; form-action 'self'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "geolocation=()"),
    ("Cache-Control", "no-store"),
];

fn resp(status: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut s = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n", body.len());
    for (k, v) in headers {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str("\r\n");
    s.push_str(body);
    s
}

fn clean() -> String {
    resp("200 OK", CLEAN_HEADERS, "<html><body>ok</body></html>")
}

fn entry(path: &str, https: bool, resp: &str) -> HistEntry {
    entry_origin(path, https, None, resp)
}

fn entry_origin(path: &str, https: bool, origin: Option<&str>, resp: &str) -> HistEntry {
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n");
    if let Some(o) = origin {
        req.push_str(&format!("Origin: {o}\r\n"));
    }
    req.push_str("\r\n");
    HistEntry {
        mime_memo: Default::default(),
        item_uuid: None,
        id: 1,
        ts: 0,
        method: "GET".into(),
        host: "example.com".into(),
        port: if https { 443 } else { 80 },
        https,
        path: path.into(),
        status: "200".into(),
        resp_len: resp.len(),
        req_raw: req.into_bytes().into(),
        resp_raw: Some(resp.as_bytes().to_vec().into()),
        note: None,
        highlight: None,
        audited: false,
        params: false,
        edited: false,
        orig_req: None,
        orig_resp: None,
        extension: String::new(),
        title: String::new(),
        cookies: String::new(),
        listener_port: 0,
        ip: String::new(),
        diffs: None,
        source: Default::default(),
        timing: None,
    }
}

fn has(v: &[ScanIssue], c: CheckDef) -> bool {
    v.iter().any(|i| i.name == c.name && i.sev == c.sev)
}

#[test]
fn check_library_is_derived_from_the_registry() {
    crate::test_checks();
    let lib = check_library();
    // AR-10: the catalogue is the registry, not a second hand-kept list.
    assert_eq!(
        lib.len(),
        passive_checks::PASSIVE_CHECKS.len(),
        "one catalogue entry per registered unit"
    );

    let mut ids = std::collections::BTreeSet::new();
    for c in lib {
        assert!(c.id.starts_with("passive."), "{}", c.id);
        assert!(ids.insert(c.id), "duplicate id {}", c.id);
        assert!(!c.name.is_empty());
        assert!(
            ["high", "medium", "low", "info"].contains(&c.sev),
            "{}",
            c.sev
        );
        assert!(
            ["Certain", "Firm", "Tentative"].contains(&c.confidence),
            "{}",
            c.confidence
        );
        let meta = c.meta();
        assert_eq!((meta.id, meta.issue), (c.id, c.name));
        assert_eq!(meta.severity.map(Severity::as_str), Some(c.sev));
        assert_eq!(meta.confidence.map(Confidence::as_str), Some(c.confidence));
    }
    assert!(ids.contains("passive.hsts-missing"));
    assert!(ids.contains("passive.csp-not-enforced"));
    assert!(ids.contains("passive.vulnerable-js-dependency"));
}

#[test]
fn clean_https_response_produces_no_issues() {
    crate::test_checks();
    let v = passive_check(&entry("/", true, &clean()));
    assert!(
        v.is_empty(),
        "unexpected: {:?}",
        v.iter().map(|i| &i.name).collect::<Vec<_>>()
    );
}

#[test]
fn unencrypted_communications_only_over_http() {
    crate::test_checks();
    // plain HTTP: reported
    assert!(has(
        &passive_check(&entry("/", false, &clean())),
        CH_CLEARTEXT
    ));
    // HTTPS: not reported
    assert!(!has(
        &passive_check(&entry("/", true, &clean())),
        CH_CLEARTEXT
    ));
}

#[test]
fn hsts_is_only_reported_over_https() {
    crate::test_checks();
    let no_hsts: Vec<_> = CLEAN_HEADERS
        .iter()
        .copied()
        .filter(|(k, _)| *k != "Strict-Transport-Security")
        .collect();
    let body = "<html><body>ok</body></html>";
    // positive: an HTTPS origin without the header
    assert!(has(
        &passive_check(&entry("/", true, &resp("200 OK", &no_hsts, body))),
        CH_HSTS
    ));
    // negative: plain HTTP cannot enforce HSTS, so the check stays quiet
    assert!(!has(
        &passive_check(&entry("/", false, &resp("200 OK", &no_hsts, body))),
        CH_HSTS
    ));
    // negative: the header is present
    assert!(!has(&passive_check(&entry("/", true, &clean())), CH_HSTS));
}

#[test]
fn every_missing_security_header_is_a_separate_issue() {
    crate::test_checks();
    let bare = resp(
        "200 OK",
        &[("Content-Type", "text/html")],
        "<html><a href=\"/x\">x</a></html>",
    );
    let v = passive_check(&entry("/", true, &bare));
    for c in [
        CH_HSTS,
        CH_CSP,
        CH_FRAME,
        CH_XCTO,
        CH_REFERRER,
        CH_PERMISSIONS,
    ] {
        assert!(has(&v, c), "missing {}", c.id);
    }
    // one issue per header, not a lump: six distinct names
    let names: std::collections::BTreeSet<_> = v
        .iter()
        .map(|i| i.name.as_str())
        .filter(|n| {
            n.contains("header")
                || n.contains("policy")
                || n.contains("Frameable")
                || n.contains("transport")
        })
        .collect();
    assert!(names.len() >= 6);
    // negative: the clean response reports none of them
    let clean_v = passive_check(&entry("/", true, &clean()));
    for c in [
        CH_HSTS,
        CH_CSP,
        CH_FRAME,
        CH_XCTO,
        CH_REFERRER,
        CH_PERMISSIONS,
    ] {
        assert!(!has(&clean_v, c), "false positive {}", c.id);
    }
}

/// burp.Zm7y: CSP frame-ancestors does not suppress the issue; a page
/// without a URL-bearing element, a redirect, a POST and XFO DENY /
/// SAMEORIGIN do.
#[test]
fn frameable_follows_burp_zm7y() {
    crate::test_checks();
    let h: Vec<_> = CLEAN_HEADERS
        .iter()
        .copied()
        .filter(|(k, _)| *k != "X-Frame-Options")
        .collect();
    let linked = "<html><body><a href='/next'>n</a></body></html>";
    let v = passive_check(&entry("/", true, &resp("200 OK", &h, linked)));
    assert!(has(&v, CH_FRAME));
    assert_eq!(
        v.iter().find(|i| i.name == CH_FRAME.name).unwrap().sev,
        "info"
    );
    assert!(!has(
        &passive_check(&entry(
            "/",
            true,
            &resp("200 OK", &h, "<html><p>no links</p><abbr>x</abbr></html>")
        )),
        CH_FRAME
    ));
    assert!(has(
        &passive_check(&entry("/", true, &resp("404 Not Found", &h, linked))),
        CH_FRAME
    ));
    assert!(!has(
        &passive_check(&entry("/", true, &resp("302 Found", &h, linked))),
        CH_FRAME
    ));
    assert!(!has(
        &passive_check(&entry("/", true, &resp("200 OK", CLEAN_HEADERS, linked))),
        CH_FRAME
    ));
    let mut post = entry("/", true, &resp("200 OK", &h, linked));
    post.req_raw = b"POST / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        .to_vec()
        .into();
    assert!(!has(&passive_check(&post), CH_FRAME));
}

#[test]
fn cookie_flags_are_checked_individually() {
    crate::test_checks();
    let body = "<html></html>";
    let mut h = CLEAN_HEADERS.to_vec();
    h.push((
        "Set-Cookie",
        "sessionid=0123456789abcdef0123456789abcdef; Path=/",
    ));
    let v = passive_check(&entry("/", true, &resp("200 OK", &h, body)));
    assert!(has(&v, CH_COOKIE_SECURE));
    assert!(has(&v, CH_COOKIE_HTTPONLY));
    assert!(has(&v, CH_COOKIE_SAMESITE));

    // negative: fully flagged non-session cookie
    let mut h2 = CLEAN_HEADERS.to_vec();
    h2.push(("Set-Cookie", "theme=dark; Secure; HttpOnly; SameSite=Lax"));
    let v2 = passive_check(&entry("/", true, &resp("200 OK", &h2, body)));
    assert!(!has(&v2, CH_COOKIE_SECURE));
    assert!(!has(&v2, CH_COOKIE_HTTPONLY));
    assert!(!has(&v2, CH_COOKIE_SAMESITE));
    assert!(!has(&v2, CH_COOKIE_SAMESITE_NONE));
}

#[test]
fn secure_flag_is_only_required_on_https() {
    crate::test_checks();
    let mut h = CLEAN_HEADERS.to_vec();
    h.push(("Set-Cookie", "sid=abc; HttpOnly; SameSite=Strict"));
    let v = passive_check(&entry("/", false, &resp("200 OK", &h, "<html></html>")));
    assert!(!has(&v, CH_COOKIE_SECURE));
}

#[test]
fn samesite_none_without_secure_is_reported() {
    crate::test_checks();
    let mut h = CLEAN_HEADERS.to_vec();
    h.push(("Set-Cookie", "sid=abc; HttpOnly; SameSite=None"));
    let v = passive_check(&entry("/", true, &resp("200 OK", &h, "<html></html>")));
    assert!(has(&v, CH_COOKIE_SAMESITE_NONE));
}

#[test]
fn cors_wildcard_null_and_reflection_with_credentials() {
    crate::test_checks();
    let json = resp(
        "200 OK",
        &[
            ("Content-Type", "application/json"),
            ("Strict-Transport-Security", "max-age=31536000"),
        ],
        "{}",
    );
    let wild = entry_origin(
        "/api",
        true,
        None,
        &resp(
            "200 OK",
            &[
                ("Content-Type", "application/json"),
                ("Access-Control-Allow-Origin", "*"),
            ],
            "{}",
        ),
    );
    assert!(has(&passive_check(&wild), CH_CORS_WILDCARD));

    let creds = entry_origin(
        "/api",
        true,
        Some("https://evil.test"),
        &resp(
            "200 OK",
            &[
                ("Content-Type", "application/json"),
                ("Access-Control-Allow-Origin", "https://evil.test"),
                ("Access-Control-Allow-Credentials", "true"),
            ],
            "{}",
        ),
    );
    assert!(has(&passive_check(&creds), CH_CORS_CREDS));

    let null = entry_origin(
        "/api",
        true,
        Some("null"),
        &resp(
            "200 OK",
            &[
                ("Content-Type", "application/json"),
                ("Access-Control-Allow-Origin", "null"),
            ],
            "{}",
        ),
    );
    assert!(has(&passive_check(&null), CH_CORS_NULL));

    // negative: fixed allow-list that does not reflect the caller
    let fixed = entry_origin(
        "/api",
        true,
        Some("https://evil.test"),
        &resp(
            "200 OK",
            &[
                ("Content-Type", "application/json"),
                ("Access-Control-Allow-Origin", "https://example.com"),
            ],
            "{}",
        ),
    );
    let v = passive_check(&fixed);
    assert!(!has(&v, CH_CORS_CREDS));
    assert!(!has(&v, CH_CORS_REFLECT));
    assert!(!has(&v, CH_CORS_WILDCARD));
    assert!(!has(&v, CH_CORS_NULL));
    // sanity: the json body itself raises nothing but Burp's cacheable
    // HTTPS response (no Cache-Control)
    assert!(
        passive_check(&entry("/api", true, &json))
            .iter()
            .all(|i| i.name == CH_CACHE.name)
    );
}

#[test]
fn reflected_origin_without_credentials_is_low() {
    crate::test_checks();
    let e = entry_origin(
        "/api",
        true,
        Some("https://evil.test"),
        &resp(
            "200 OK",
            &[
                ("Content-Type", "application/json"),
                ("Access-Control-Allow-Origin", "https://evil.test"),
            ],
            "{}",
        ),
    );
    assert!(has(&passive_check(&e), CH_CORS_REFLECT));
}

#[test]
fn technology_headers_are_reported() {
    crate::test_checks();
    let mut h = CLEAN_HEADERS.to_vec();
    h.push(("Server", "nginx/1.18.0"));
    h.push(("X-Powered-By", "PHP/8.1.2"));
    h.push(("X-AspNet-Version", "4.0.30319"));
    let v = passive_check(&entry("/", true, &resp("200 OK", &h, "<html></html>")));
    assert!(has(&v, CH_SERVER));
    assert!(has(&v, CH_XPB));
    assert!(has(&v, CH_ASPNET));
    let clean_v = passive_check(&entry("/", true, &clean()));
    assert!(!has(&clean_v, CH_SERVER));
    assert!(!has(&clean_v, CH_XPB));
}

#[test]
fn stack_traces_are_disclosed() {
    crate::test_checks();
    let body = "<html><pre>Traceback (most recent call last):\n  File \"app.py\"</pre></html>";
    let v = passive_check(&entry("/", true, &resp("200 OK", CLEAN_HEADERS, body)));
    assert!(
        v.iter()
            .any(|i| i.name == "Python stack trace disclosed in response")
    );
    assert!(
        !passive_check(&entry("/", true, &clean()))
            .iter()
            .any(|i| i.name.contains("stack trace"))
    );
}

#[test]
fn directory_listing_is_detected() {
    crate::test_checks();
    for title in ["Index of /backup", "listing directory /backup"] {
        let body = format!("<html><head><title>{title}</title></head></html>");
        assert!(has(
            &passive_check(&entry(
                "/backup/",
                true,
                &resp("200 OK", CLEAN_HEADERS, &body)
            )),
            CH_DIR_LISTING
        ));
    }
    assert!(!has(
        &passive_check(&entry("/", true, &clean())),
        CH_DIR_LISTING
    ));
}

#[test]
fn git_and_env_files_served_from_the_web_root() {
    crate::test_checks();
    let git = resp(
        "200 OK",
        CLEAN_HEADERS,
        "[core]\n\trepositoryformatversion = 0\n",
    );
    assert!(has(
        &passive_check(&entry("/.git/config", true, &git)),
        CH_GIT
    ));
    assert!(!has(&passive_check(&entry("/config", true, &git)), CH_GIT));

    let env = resp(
        "200 OK",
        CLEAN_HEADERS,
        "APP_KEY=base64:abc\nDB_PASSWORD=hunter2\n",
    );
    assert!(has(&passive_check(&entry("/.env", true, &env)), CH_ENV));
    assert!(!has(
        &passive_check(&entry("/settings", true, &env)),
        CH_ENV
    ));
}

#[test]
fn login_form_over_http_and_mixed_content() {
    crate::test_checks();
    let body = "<html><form action=\"http://example.com/login\"><input type=\"password\" name=\"p\" autocomplete=\"off\"></form></html>";
    let v = passive_check(&entry(
        "/login",
        false,
        &resp("200 OK", CLEAN_HEADERS, body),
    ));
    assert!(has(&v, CH_LOGIN_HTTP));

    // negative: HTTPS action, no mixed content
    let ok = "<html><form action=\"https://example.com/login\"><input type=\"password\" name=\"p\" autocomplete=\"off\"></form></html>";
    assert!(!has(
        &passive_check(&entry("/login", true, &resp("200 OK", CLEAN_HEADERS, ok))),
        CH_LOGIN_HTTP
    ));

    let mixed = "<html><script src=\"http://cdn.example/x.js\"></script></html>";
    assert!(has(
        &passive_check(&entry("/", true, &resp("200 OK", CLEAN_HEADERS, mixed))),
        CH_MIXED
    ));
    let clean_src = "<html><script src=\"https://cdn.example/x.js\"></script></html>";
    assert!(!has(
        &passive_check(&entry("/", true, &resp("200 OK", CLEAN_HEADERS, clean_src))),
        CH_MIXED
    ));
}

#[test]
fn password_field_without_autocomplete_off() {
    crate::test_checks();
    let body = "<html><form action=\"https://example.com/login\"><input type=\"password\" name=\"p\"></form></html>";
    assert!(has(
        &passive_check(&entry("/login", true, &resp("200 OK", CLEAN_HEADERS, body))),
        CH_AUTOCOMPLETE
    ));
    let ok = "<html><form action=\"https://example.com/login\"><input type=\"password\" name=\"p\" autocomplete=\"new-password\"></form></html>";
    assert!(!has(
        &passive_check(&entry("/login", true, &resp("200 OK", CLEAN_HEADERS, ok))),
        CH_AUTOCOMPLETE
    ));
}

#[test]
fn cacheable_https_response_follows_burps_rule() {
    crate::test_checks();
    let no_cc: Vec<_> = CLEAN_HEADERS
        .iter()
        .copied()
        .filter(|(k, _)| *k != "Cache-Control")
        .collect();
    let page = "<html><p>account</p></html>";
    // Any HTTPS 2xx text-like response with no directive, sensitive or not.
    assert!(has(
        &passive_check(&entry("/a", true, &resp("200 OK", &no_cc, page))),
        CH_CACHE
    ));
    let mut public = no_cc.clone();
    public.push(("Cache-Control", "public, max-age=60"));
    assert!(has(
        &passive_check(&entry("/a", true, &resp("200 OK", &public, page))),
        CH_CACHE
    ));
    // Kept out by Cache-Control, Pragma or a meta tag.
    assert!(!has(
        &passive_check(&entry("/a", true, &resp("200 OK", CLEAN_HEADERS, page))),
        CH_CACHE
    ));
    let mut pragma = no_cc.clone();
    pragma.push(("Pragma", "no-cache"));
    assert!(!has(
        &passive_check(&entry("/a", true, &resp("200 OK", &pragma, page))),
        CH_CACHE
    ));
    let meta = "<html><head><meta http-equiv=\"Cache-Control\" content=\"no-store\"></head></html>";
    assert!(!has(
        &passive_check(&entry("/a", true, &resp("200 OK", &no_cc, meta))),
        CH_CACHE
    ));
    // Not over plain HTTP, not for a redirect or an error, not for an image.
    assert!(!has(
        &passive_check(&entry("/a", false, &resp("200 OK", &no_cc, page))),
        CH_CACHE
    ));
    assert!(!has(
        &passive_check(&entry("/a", true, &resp("404 Not Found", &no_cc, page))),
        CH_CACHE
    ));
    let mut png: Vec<_> = no_cc
        .iter()
        .copied()
        .filter(|(k, _)| *k != "Content-Type")
        .collect();
    png.push(("Content-Type", "image/png"));
    assert!(!has(
        &passive_check(&entry(
            "/i.png",
            true,
            &resp("200 OK", &png, "\u{89}PNG\r\n\u{1a}\n")
        )),
        CH_CACHE
    ));
}

#[test]
fn cross_host_redirect_carrying_a_session_cookie() {
    crate::test_checks();
    let mut h = CLEAN_HEADERS.to_vec();
    h.push(("Location", "https://other.example/next"));
    h.push((
        "Set-Cookie",
        "sessionid=0123456789abcdef0123456789abcdef; Secure; HttpOnly; SameSite=Lax",
    ));
    let v = passive_check(&entry("/login", true, &resp("302 Found", &h, "")));
    assert!(has(&v, CH_REDIRECT_COOKIE));

    // negative: same-host redirect
    let mut same = CLEAN_HEADERS.to_vec();
    same.push(("Location", "https://example.com/home"));
    same.push((
        "Set-Cookie",
        "sessionid=0123456789abcdef0123456789abcdef; Secure; HttpOnly; SameSite=Lax",
    ));
    assert!(!has(
        &passive_check(&entry("/login", true, &resp("302 Found", &same, ""))),
        CH_REDIRECT_COOKIE
    ));
}

#[test]
fn email_private_ip_and_card_numbers_are_disclosed() {
    crate::test_checks();
    let body = "<html>Contact admin@example.com from 10.1.2.3, card 4111 1111 1111 1111.</html>";
    let v = passive_check(&entry("/", true, &resp("200 OK", CLEAN_HEADERS, body)));
    assert!(has(&v, CH_EMAIL));
    assert!(has(&v, CH_PRIVATE_IP));
    assert!(has(&v, CH_CREDIT_CARD));
    let clean_v = passive_check(&entry("/", true, &clean()));
    assert!(!has(&clean_v, CH_EMAIL));
    assert!(!has(&clean_v, CH_PRIVATE_IP));
    assert!(!has(&clean_v, CH_CREDIT_CARD));
}

#[test]
fn robots_txt_is_reported() {
    crate::test_checks();
    assert!(has(
        &passive_check(&entry(
            "/robots.txt",
            true,
            &resp("200 OK", CLEAN_HEADERS, "Disallow: /admin")
        )),
        CH_ROBOTS
    ));
    assert!(!has(&passive_check(&entry("/", true, &clean())), CH_ROBOTS));
}

#[test]
fn binary_bodies_are_ignored_entirely() {
    crate::test_checks();
    let mut body = Vec::from(&b"SQL syntax error admin@example.com 10.1.2.3"[..]);
    body.push(0);
    let mut raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nStrict-Transport-Security: max-age=31536000\r\n\r\n".to_vec();
    raw.extend_from_slice(&body);
    let mut e = entry("/", true, &clean());
    e.resp_raw = Some(raw.into());
    assert!(passive_check(&e).is_empty());
}

#[test]
fn long_bodies_are_read_to_256_kb_by_the_text_checks_and_to_2_mb_by_the_byte_checks() {
    crate::test_checks();
    assert_eq!(MAX_BODY_SCAN, 256 * 1024);
    assert_eq!(MAX_BYTE_SCAN, 2 * 1024 * 1024);
    let mut near = String::from("<html>");
    near.push_str(&"a".repeat(1000));
    near.push_str("SQL syntax");
    near.push_str(&"b".repeat(MAX_BODY_SCAN));
    let v = passive_check(&entry("/", true, &resp("200 OK", CLEAN_HEADERS, &near)));
    assert!(
        v.iter().any(|i| i.name.contains("SQL error")),
        "match inside the cap"
    );

    let mut far = String::from("<html>");
    far.push_str(&"a".repeat(MAX_BODY_SCAN + 1024));
    far.push_str("SQL syntax admin@example.com");
    let v2 = passive_check(&entry("/", true, &resp("200 OK", CLEAN_HEADERS, &far)));
    assert!(
        !v2.iter().any(|i| i.name.contains("SQL error")),
        "match past the cap"
    );
    // #2053: an address is looked for in the first 2 MB.
    assert!(has(&v2, CH_EMAIL));

    let mut farther = String::from("<html>");
    farther.push_str(&"a".repeat(MAX_BYTE_SCAN + 1024));
    farther.push_str(" admin@example.com");
    let v3 = passive_check(&entry("/", true, &resp("200 OK", CLEAN_HEADERS, &farther)));
    assert!(!has(&v3, CH_EMAIL), "past what any passive check reads");
}

/// #2053: a body longer than the passive checks read is said in the event
/// log, once for a host and limit; a binary one, which no check reads, is
/// not.
#[test]
fn a_body_longer_than_the_passive_checks_read_is_said_once() {
    crate::test_checks();
    let shared = net::Shared::in_memory();
    let said = || {
        let events = shared.events.lock();
        let lines = events.iter().filter(|e| e.contains("Passive checks: "));
        lines.cloned().collect::<Vec<String>>()
    };
    let page = |len: usize| {
        let body = format!("<html>{}</html>", "a ".repeat(len / 2));
        entry("/export", true, &resp("200 OK", CLEAN_HEADERS, &body))
    };
    passive_check_live(&shared, &page(1000));
    passive_check_live(&shared, &page(MAX_BODY_SCAN - 100));
    assert_eq!(said(), Vec::<String>::new());

    passive_check_live(&shared, &page(MAX_BODY_SCAN + 100));
    passive_check_live(&shared, &page(MAX_BODY_SCAN + 5000));
    let lines = said();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("example.com sent a response body of 262257 bytes (/export)"));
    assert!(lines[0].contains("read the first 256 KB of a body") && lines[0].contains("read 2 MB"));

    passive_check_live(&shared, &page(MAX_BYTE_SCAN + 100));
    passive_check_live(&shared, &page(MAX_BYTE_SCAN + 5000));
    let lines = said();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[1].contains("No passive check reads past the first 2 MB"));

    // Another host is told of its own.
    let mut other = page(MAX_BODY_SCAN + 100);
    other.host = "other.example".into();
    passive_check_live(&shared, &other);
    assert_eq!(said().len(), 3);

    // A download: nothing in it is read, and nothing is said.
    let mut download =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec();
    download.extend(std::iter::repeat_n([0u8, 1, 2, 255], MAX_BYTE_SCAN).flatten());
    let mut binary = page(10);
    binary.host = "files.example".into();
    binary.resp_raw = Some(download.into());
    passive_check_live(&shared, &binary);
    assert_eq!(said().len(), 3);
}

#[test]
fn passive_issues_are_deduplicated_per_host_and_path() {
    crate::test_checks();
    let shared = net::Shared::new();
    // X-Powered-By is a WebProbe extra check (no Burp KB entry).
    shared.scan_cfg.extra_checks.store(true, Ordering::SeqCst);
    let mut h = CLEAN_HEADERS.to_vec();
    h.push(("X-Powered-By", "Express"));
    let e = entry("/app", true, &resp("200 OK", &h, "<html></html>"));
    let first = passive_check(&e);
    assert_eq!(first.len(), 1, "only the X-Powered-By issue");
    add_passive_issues(&shared, passive_check(&e));
    add_passive_issues(&shared, passive_check(&e));
    assert_eq!(shared.issues.lock().len(), 1);
    // a different path is a different issue
    let other = entry("/other", true, &resp("200 OK", &h, "<html></html>"));
    add_passive_issues(&shared, passive_check(&other));
    assert_eq!(shared.issues.lock().len(), 2);
}

#[test]
fn body_and_json_insertion_points() {
    let form = "POST /login?x=1 HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\nuser=a&pw=b%21";
    let pts = insertion_points(form);
    // Parameters first; the body and URL parameter-name points, the
    // synthesised Referer and the URL path filename point follow
    // (burp.Zuq.Zs order).
    let names: Vec<_> = pts
        .iter()
        .map(|p| (p.name.as_str(), p.value.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![
            ("x", "1"),
            ("user", "a"),
            ("pw", "b!"),
            ("", "1"),
            ("", "1"),
            ("Referer", SYNTH_REFERER),
            ("URL path filename", "login")
        ]
    );
    let r = inject(form, &pts[1], "a%27");
    assert!(
        r.ends_with("user=a%27&pw=b%21") && r.contains("Content-Length: 17\r\n"),
        "{r}"
    );
    let json = "POST /rest/user/login HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"email\":\"a@b.c\",\"n\":{\"k\":5}}";
    let pts: Vec<InsertionPoint> = insertion_points(json)
        .into_iter()
        .filter(|p| matches!(p.kind, IpKind::Json(_)))
        .collect();
    assert_eq!(pts.len(), 2);
    let r = inject_payload(json, &pts[0], "a@b.c'");
    let body = r.split("\r\n\r\n").nth(1).unwrap();
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["email"], "a@b.c'");
    // A deliberately percent-encoded payload reaches the JSON value as
    // written (second review, finding 17).
    let r = inject_payload(json, &pts[0], "..%2f..%2fetc");
    let v: serde_json::Value = serde_json::from_str(r.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(v["email"], "..%2f..%2fetc");
    assert_eq!(v["n"]["k"], 5);
    // URL parameter of a POST keeps the body intact.
    let q = inject(form, &insertion_points(form)[0], "2");
    assert!(
        q.starts_with("POST /login?x=2 HTTP/1.1") && q.ends_with("user=a&pw=b%21"),
        "{q}"
    );
}

#[test]
fn url_path_insertion_points_follow_burp() {
    let pts = path_insertion_points("/api-docs/swagger-ui-init.js");
    assert_eq!(
        pts,
        vec![
            ("URL path folder 1".to_string(), 0, "api-docs".to_string()),
            (
                "URL path filename".to_string(),
                1,
                "swagger-ui-init.js".to_string()
            ),
        ]
    );
    assert_eq!(
        with_path_segment("/api-docs/swagger-ui-init.js", 0, "api-docsxyz"),
        "/api-docsxyz/swagger-ui-init.js"
    );
    assert_eq!(with_path_segment("/a/b?q=1", 1, "bz"), "/a/bz?q=1");
    assert_eq!(path_insertion_points("/ftp/").len(), 1);
    assert!(path_insertion_points("/").is_empty());
}

/// burp.Zuq.Zs order: params (URL, body), cookies, X-* headers,
/// User-Agent, Referer, URL path folders, URL path filename; skip-listed
/// cookies never count; one cap of 30 over the accepted points.
/// End to end on 127.0.0.1: a guestbook whose POST stores the comment and
/// redirects to the page that renders it (stored XSS through the
/// redirect retrieval request), and a page that shows the theme cookie
/// (reflected XSS on a cookie insertion point, medium). The body of the
/// redirect echoes the cookie too, where no browser shows it (#2183).
#[test]
fn active_scan_finds_stored_xss_and_cookie_xss_on_a_local_server() {
    crate::test_checks();
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stored = std::sync::Arc::new(webprobe_support::sync::Mutex::new(String::from("first!")));
    let store = stored.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let n = s.read(&mut buf).unwrap_or(0);
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw).to_string();
                let done = text.find("\r\n\r\n").is_some_and(|h| {
                    let cl = text[..h]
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
            let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
            let theme = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                .and_then(|l| {
                    l.split(';').find_map(|p| {
                        p.trim()
                            .trim_start_matches("Cookie:")
                            .trim()
                            .strip_prefix("theme=")
                            .map(str::to_string)
                    })
                })
                .map(|v| String::from_utf8_lossy(&pct_decode(&v)).to_string())
                .unwrap_or_default();
            let resp = if head.starts_with("POST /comment") {
                if let Some(v) = body.split('&').find_map(|kv| kv.strip_prefix("c=")) {
                    // A guestbook: comments accumulate (replaying the
                    // POST, as Burp's retrieval does, keeps earlier ones).
                    let c = String::from_utf8_lossy(&pct_decode(&v.replace('+', " "))).to_string();
                    let mut g = store.lock();
                    g.push_str("<br>");
                    g.push_str(&c);
                }
                let b = format!("<p>theme {theme}</p>");
                format!(
                    "HTTP/1.1 303 See Other\r\nLocation: /comments\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                    b.len()
                )
            } else if target == "/comments" {
                let b = format!("<html><body><p>{}</p></body></html>", store.lock());
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                    b.len()
                )
            } else if target == "/account" {
                let b = format!("<p>theme {theme}</p>");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                    b.len()
                )
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            };
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let shared = net::Shared::new();
    let req = format!(
        "POST /comment HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: theme=light\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 4\r\n\r\nc=hi"
    );
    let mut e = entry("/comment", false, "");
    e.method = "POST".into();
    e.host = "127.0.0.1".into();
    e.port = port;
    e.req_raw = req.into_bytes().into();
    let mut account = entry("/account", false, "");
    account.host = "127.0.0.1".into();
    account.port = port;
    account.req_raw =
        format!("GET /account HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: theme=light\r\n\r\n")
            .into_bytes()
            .into();
    for item in [e, account] {
        start_active_scan(shared.clone(), item, &[], &[]);
        let t0 = std::time::Instant::now();
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(120) {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(!shared.scan.is_busy(), "scan did not finish");
    }
    let issues = shared.issues.lock();
    let names: Vec<_> = issues
        .iter()
        .map(|i| {
            (
                i.name.clone(),
                i.sev.clone(),
                i.detail.chars().take(60).collect::<String>(),
            )
        })
        .collect();
    let reflected = |i: &&ScanIssue| i.name == "Cross-site scripting (reflected)";
    let paths: Vec<&str> = issues
        .iter()
        .filter(reflected)
        .map(|i| i.path.as_str())
        .collect();
    assert_eq!(paths, ["/account"], "{names:?}");
    let stored_xss = issues
        .iter()
        .find(|i| i.name == "Cross-site scripting (stored)")
        .unwrap_or_else(|| panic!("no stored XSS: {names:?}"));
    assert!(
        stored_xss
            .detail
            .starts_with("The value of the c request parameter:")
            && stored_xss.detail.contains("\"POST /comment HTTP/1.1\""),
        "{}",
        stored_xss.detail
    );
    let cookie_xss = issues
        .iter()
        .find(|i| {
            i.name == "Cross-site scripting (reflected)"
                && i.detail.starts_with("The value of the theme cookie:")
        })
        .unwrap_or_else(|| panic!("no cookie XSS: {names:?}"));
    assert_eq!(cookie_xss.sev, "medium");
    // The text says the payload came back unencoded, not that it ran (#1062).
    assert!(
        cookie_xss.detail.contains("was reflected unencoded")
            && !cookie_xss.detail.contains("executed"),
        "{}",
        cookie_xss.detail
    );
    drop(stored);
}

/// A deliberately vulnerable HTTP/1.1 server on 127.0.0.1 (random port)
/// for the characterisation test: /search reflects `q` raw, reads
/// /etc/passwd through `file`, raises a MySQL error on an odd number of
/// quotes in `id` and echoes X-Forwarded-For; /go redirects to `url`
/// (decoded, CR/LF kept); /transfer accepts any POST; /xml expands an
/// external entity pointing at /etc/passwd; `sort` lands HTML-escaped in
/// a script string, `tpl` renders {{a*b}}, /board keeps every `msg` and
/// shows them on later pages; /item is a numeric SQL sink that is both
/// error-based and boolean, so the error-based issue must suppress the
/// boolean one. Every response reflects
/// Origin with credentials; TRACE echoes the request; OPTIONS allows PUT
/// and DELETE.
fn characterisation_server() -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let board = std::sync::Arc::new(webprobe_support::sync::Mutex::new(Vec::<String>::new()));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let board = board.clone();
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut raw = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    let n = s.read(&mut buf).unwrap_or(0);
                    raw.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&raw).to_string();
                    let done = text.find("\r\n\r\n").is_some_and(|h| {
                        let cl = text[..h]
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
                let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let header = |name: &str| {
                    head.lines().skip(1).find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case(name)
                            .then(|| v.trim().to_string())
                    })
                };
                let (path, query) = target.split_once('?').unwrap_or((&target, ""));
                let param = |name: &str| {
                    query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix(&format!("{name}=")))
                        .map(|v| {
                            String::from_utf8_lossy(&pct_decode(&v.replace('+', " "))).to_string()
                        })
                };
                let cors = header("Origin").map(|o| format!("Access-Control-Allow-Origin: {o}\r\nAccess-Control-Allow-Credentials: true\r\n")).unwrap_or_default();
                let ok = |ct: &str, extra: &str, b: &str| {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\n{cors}{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                };
                let resp = if method == "TRACE" {
                    ok("message/http", "", &format!("{head}\r\n\r\n"))
                } else if method == "OPTIONS" {
                    ok(
                        "text/plain",
                        "Allow: GET, POST, PUT, DELETE, OPTIONS\r\n",
                        "",
                    )
                } else if path == "/search" {
                    let q = param("q").unwrap_or_default();
                    let file = param("file").unwrap_or_default();
                    let file = file.split('\0').next().unwrap_or("").to_string();
                    let id = param("id").unwrap_or_default();
                    let sort = param("sort")
                        .unwrap_or_default()
                        .replace('"', "&quot;")
                        .replace('<', "&lt;");
                    let tpl = param("tpl").unwrap_or_default();
                    // A naive template engine: {{a*b}} renders the product.
                    let tpl = {
                        static RE: std::sync::LazyLock<regex::Regex> =
                            std::sync::LazyLock::new(|| {
                                regex::Regex::new(r"\{\{(\d+)\*(\d+)\}\}").unwrap()
                            });
                        &RE
                    }
                    .replace_all(&tpl, |c: &regex::Captures| {
                        (c[1].parse::<u64>().unwrap_or(0) * c[2].parse::<u64>().unwrap_or(0))
                            .to_string()
                    })
                    .replace('<', "&lt;");
                    let mut b = format!(
                        "<html><body><h1>Search</h1><p>Results for {q}</p><p>{tpl}</p><script>var sort = \"{sort}\";</script>"
                    );
                    if file.ends_with("/etc/passwd") {
                        b.push_str("<pre>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\n</pre>");
                    }
                    if id.matches('\'').count() % 2 == 1 {
                        b.push_str(
                            "<p>You have an error in your SQL syntax near ''' at line 1</p>",
                        );
                    }
                    if let Some(x) = header("X-Forwarded-For") {
                        b.push_str(&format!("<!-- client {x} -->"));
                    }
                    b.push_str("</body></html>");
                    ok("text/html; charset=utf-8", "", &b)
                } else if path == "/item" {
                    // Numeric SQL sink: an odd number of quotes is a
                    // syntax error; `or A=B` (quotes ignored) is a
                    // boolean condition that selects every row when true.
                    let id = param("id").unwrap_or_default();
                    let b = if id.matches('\'').count() % 2 == 1 {
                        "<html><body><p>You have an error in your SQL syntax near '' at line 1</p></body></html>"
                    } else {
                        let cond = {
                            static RE: std::sync::LazyLock<regex::Regex> =
                                std::sync::LazyLock::new(|| {
                                    regex::Regex::new(r"or (\d+)=(\d+)").unwrap()
                                });
                            &RE
                        }
                        .captures(&id.replace('\'', ""))
                        .map(|c| c[1].parse::<u64>().ok() == c[2].parse::<u64>().ok());
                        match cond {
                            Some(true) => {
                                "<html><body><ul><li>apple</li><li>banana</li><li>cherry</li></ul></body></html>"
                            }
                            Some(false) => "<html><body><ul></ul></body></html>",
                            None => "<html><body><ul><li>apple</li></ul></body></html>",
                        }
                    };
                    ok("text/html", "", b)
                } else if path == "/board" {
                    // Every msg is kept and shown on every later /board page.
                    let mut log = board.lock();
                    if let Some(m) = param("msg") {
                        log.push(m.replace('<', "&lt;"));
                    }
                    let b = format!(
                        "<html><body><ul>{}</ul></body></html>",
                        log.iter()
                            .map(|m| format!("<li>{m}</li>"))
                            .collect::<String>()
                    );
                    ok("text/html", "", &b)
                } else if path == "/go" {
                    let url = param("url").unwrap_or_default();
                    let b = "<html><body>moved</body></html>";
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: {url}\r\nContent-Type: text/html\r\n{cors}Content-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                } else if path == "/transfer" {
                    if method == "POST" {
                        ok(
                            "text/html",
                            "",
                            "<html><body><p>Transferred</p></body></html>",
                        )
                    } else {
                        ok(
                            "text/html",
                            "",
                            "<html><body><form method=\"POST\"><input name=\"csrf_token\" value=\"fresh000000\"></form></body></html>",
                        )
                    }
                } else if path == "/xml" && method == "POST" {
                    let b = if body.contains("SYSTEM \"file:///etc/passwd\"") {
                        "<result>root:x:0:0:root:/root:/bin/bash</result>"
                    } else {
                        "<result>ok</result>"
                    };
                    ok("application/xml", "", b)
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    port
}

/// Characterisation of the whole active scan: four scans against
/// [`characterisation_server`], the sorted (name, severity, confidence,
/// path) list of every issue they raise. The scanner refactor must keep
/// this list identical.
#[test]
fn scan_configuration_switches_checks_and_insertion_types_off() {
    crate::test_checks();
    let port = characterisation_server();
    let host = format!("127.0.0.1:{port}");
    let scan = |config: crate::scan_config::ScanConfig| -> Vec<String> {
        let shared = net::Shared::new();
        *crate::scan_config::shared_config(&shared).lock() = config;
        let mut e = entry("/item?id=5", false, "");
        e.host = "127.0.0.1".into();
        e.port = port;
        e.req_raw = format!("GET /item?id=5 HTTP/1.1\r\nHost: {host}\r\n\r\n")
            .into_bytes()
            .into();
        start_active_scan(shared.clone(), e, &[], &[]);
        let t0 = std::time::Instant::now();
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(120) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert_eq!(
            shared.scan.run().total.load(Ordering::SeqCst),
            shared.scan.run().done.load(Ordering::SeqCst),
            "progress settles at the end"
        );
        let mut names: Vec<String> = shared
            .issues
            .lock()
            .iter()
            .map(|i| i.name.clone())
            .collect();
        names.sort();
        names.dedup();
        names
    };
    let all = scan(Default::default());
    assert!(all.iter().any(|n| n == "SQL injection"), "{all:?}");
    // The error-based check off: the boolean check (no longer suppressed)
    // still finds the injection.
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.disabled_checks
        .insert("active.sql-injection-error".into());
    assert!(scan(cfg.clone()).iter().any(|n| n == "SQL injection"));
    // Both SQL checks off: no SQL injection reported.
    cfg.disabled_checks
        .insert("active.sql-injection-boolean".into());
    assert!(!scan(cfg).iter().any(|n| n == "SQL injection"));
    // URL parameters not attacked: the id parameter is never probed.
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.disabled_insertion.insert("url".into());
    assert!(!scan(cfg).iter().any(|n| n == "SQL injection"));
    // Every check id in the catalogue is unique.
    let ids: Vec<&str> = check_catalogue().iter().map(|c| c.0).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), ids.len());
}

/// The issues an active scan of the characterisation server reports, sorted,
/// with `concurrency` insertion points audited at once.
/// (name, severity, confidence, path) of a reported issue.
type IssueRow = (String, String, String, String);

fn characterisation_issues(concurrency: usize) -> (Arc<net::Shared>, u16, Vec<IssueRow>) {
    let port = characterisation_server();
    let shared = net::Shared::new();
    shared
        .scan_cfg
        .concurrency
        .store(concurrency, Ordering::SeqCst);
    // Every check, the WebProbe-only ones included, is characterised.
    shared.scan_cfg.extra_checks.store(true, Ordering::SeqCst);
    let host = format!("127.0.0.1:{port}");
    let form = "amount=10&csrf_token=abcdef123456";
    let xml = "<?xml version=\"1.0\"?><user><n>bob</n></user>";
    let scans: Vec<(&str, &str, String)> = vec![
        (
            "GET",
            "/search?q=hello&file=about.txt&id=1",
            format!(
                "GET /search?q=hello&file=about.txt&id=1 HTTP/1.1\r\nHost: {host}\r\nOrigin: http://127.0.0.1:{port}\r\n\r\n"
            ),
        ),
        (
            "GET",
            "/search?sort=name&tpl=x",
            format!("GET /search?sort=name&tpl=x HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        ),
        (
            "GET",
            "/item?id=5",
            format!("GET /item?id=5 HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        ),
        (
            "GET",
            "/board?msg=hi",
            format!("GET /board?msg=hi HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        ),
        (
            "GET",
            "/go?url=/home",
            format!("GET /go?url=/home HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        ),
        (
            "POST",
            "/transfer",
            format!(
                "POST /transfer HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
                form.len()
            ),
        ),
        (
            "POST",
            "/xml",
            format!(
                "POST /xml HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{xml}",
                xml.len()
            ),
        ),
    ];
    for (method, path, req) in scans {
        let mut e = entry(path, false, "");
        e.method = method.into();
        e.host = "127.0.0.1".into();
        e.port = port;
        e.req_raw = req.into_bytes().into();
        start_active_scan(shared.clone(), e, &[], &[]);
        let t0 = std::time::Instant::now();
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(180) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(!shared.scan.is_busy(), "scan of {path} did not finish");
    }
    // /item is boolean-injectable on its own, so its single SQL injection
    // row proves the error-based hit suppresses the boolean check.
    let item = |v: &str| format!("GET /item?id={v} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let item_base = send_one(&shared, false, "127.0.0.1", port, item("5").as_bytes()).unwrap();
    let boolean = run_sql_boolean_check(
        "5",
        &item_base,
        ScanSpeed::Normal,
        webprobe_variations::Accuracy::from_u8(1),
        |p| {
            send_one(
                &shared,
                false,
                "127.0.0.1",
                port,
                item(&encode_query_payload(p)).as_bytes(),
            )
        },
    );
    assert!(
        boolean.is_some(),
        "/item must be boolean-injectable for the suppression row to mean anything"
    );
    let mut got: Vec<(String, String, String, String)> = shared
        .issues
        .lock()
        .iter()
        .map(|i| {
            (
                i.name.clone(),
                i.sev.clone(),
                i.confidence.clone(),
                i.path.clone(),
            )
        })
        .collect();
    got.sort();
    (shared, port, got)
}

/// AR-05: auditing ten insertion points at once finds the same issues as
/// auditing them one by one. How often a repeated finding is listed can
/// differ (the stored-input check repeats on every later point when the
/// points run in order), so the distinct issues are compared.
#[test]
fn concurrent_active_scan_reports_the_same_issues() {
    crate::test_checks();
    let (_, _, mut got) = characterisation_issues(10);
    got.dedup();
    let mut want: Vec<(String, String, String, String)> = CHARACTERISATION_ISSUES
        .iter()
        .map(|(n, s, c, p)| (n.to_string(), s.to_string(), c.to_string(), p.to_string()))
        .collect();
    want.dedup();
    assert_eq!(got, want);
}

/// The list is the sequential engine's (one insertion point at a time):
/// its repeats are part of what is pinned.
#[test]
fn characterisation_active_scan_issue_list() {
    crate::test_checks();
    let (shared, port, got) = characterisation_issues(1);
    let host = format!("127.0.0.1:{port}");
    let want: Vec<(String, String, String, String)> = CHARACTERISATION_ISSUES
        .iter()
        .map(|(n, s, c, p)| (n.to_string(), s.to_string(), c.to_string(), p.to_string()))
        .collect();
    assert_eq!(
        got,
        want,
        "\nactual list:\n{}",
        got.iter()
            .map(|g| format!("        ({:?}, {:?}, {:?}, {:?}),", g.0, g.1, g.2, g.3))
            .collect::<Vec<_>>()
            .join("\n")
    );

    // Evidence: every issue carries the exchange(s) that confirmed it,
    // and for an injection that is the probe, not the base request.
    let issues = shared.issues.lock();
    for i in issues.iter() {
        assert!(
            !i.evidence.is_empty(),
            "no evidence on {} {}",
            i.name,
            i.path
        );
        assert!(
            i.evidence
                .iter()
                .all(|e| e.request.len() <= EVIDENCE_MAX_BYTES && e.response.is_some()),
            "{}",
            i.name
        );
    }
    let find = |name: &str, path: &str| {
        issues
            .iter()
            .find(|i| i.name == name && i.path == path)
            .unwrap_or_else(|| panic!("{name} {path}"))
    };
    let trav = find("File path traversal", "/search");
    assert_eq!(trav.evidence.len(), 2, "probe and negative control");
    assert!(String::from_utf8_lossy(&trav.evidence[1].request).contains("passwdX"));
    let sqli = find("SQL injection", "/item");
    assert_eq!(sqli.type_id, 0x0010_0200);
    assert!(
        String::from_utf8_lossy(&sqli.evidence[0].request).starts_with("GET /item?id=5' HTTP/1.1"),
        "{}",
        String::from_utf8_lossy(&sqli.evidence[0].request)
    );
    let xxe = find("XML external entity injection", "/xml");
    assert!(String::from_utf8_lossy(&xxe.evidence[0].request).contains("<!DOCTYPE"));
    assert!(
        String::from_utf8_lossy(xxe.evidence[0].response.as_deref().unwrap())
            .contains("root:x:0:0")
    );
    assert_eq!(
        find(
            "Active probe: TRACE method enabled (cross-site tracing)",
            "/go"
        )
        .type_id,
        0
    );
    drop(issues);

    // By default (extra checks off) only issue types Burp has are
    // reported: the same scan of /go raises no "Active probe" issue.
    let default = net::Shared::new();
    let mut e = entry("/go?url=x", false, "");
    e.host = "127.0.0.1".into();
    e.port = port;
    e.req_raw = format!("GET /go?url=x HTTP/1.1\r\nHost: {host}\r\n\r\n")
        .into_bytes()
        .into();
    start_active_scan(default.clone(), e, &[], &[]);
    let t0 = std::time::Instant::now();
    while default.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(180) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let names: Vec<String> = default
        .issues
        .lock()
        .iter()
        .map(|i| i.name.clone())
        .collect();
    assert!(
        names.iter().any(|n| n == "Open redirection (reflected)"),
        "{names:?}"
    );
    assert!(
        names.iter().all(|n| is_burp_issue(n)),
        "non-Burp issue types by default: {names:?}"
    );
}

/// Recorded from the pre-refactor scanner (single-threaded
/// start_active_scan, 2026-11-16) and unchanged since.
const CHARACTERISATION_ISSUES: &[(&str, &str, &str, &str)] = &[
    (
        "Active probe: TRACE method enabled (cross-site tracing)",
        "medium",
        "Firm",
        "/board",
    ),
    (
        "Active probe: TRACE method enabled (cross-site tracing)",
        "medium",
        "Firm",
        "/go",
    ),
    (
        "Active probe: TRACE method enabled (cross-site tracing)",
        "medium",
        "Firm",
        "/item",
    ),
    (
        "Active probe: TRACE method enabled (cross-site tracing)",
        "medium",
        "Firm",
        "/search",
    ),
    (
        "Active probe: TRACE method enabled (cross-site tracing)",
        "medium",
        "Firm",
        "/search",
    ),
    (
        "Active probe: TRACE method enabled (cross-site tracing)",
        "medium",
        "Firm",
        "/transfer",
    ),
    (
        "Active probe: TRACE method enabled (cross-site tracing)",
        "medium",
        "Firm",
        "/xml",
    ),
    (
        "Active probe: attacker-set header value reflected (header manipulation)",
        "low",
        "Firm",
        "/search",
    ),
    (
        "Active probe: attacker-set header value reflected (header manipulation)",
        "low",
        "Firm",
        "/search",
    ),
    (
        "Active probe: permissive HTTP methods advertised via OPTIONS",
        "low",
        "Firm",
        "/board",
    ),
    (
        "Active probe: permissive HTTP methods advertised via OPTIONS",
        "low",
        "Firm",
        "/go",
    ),
    (
        "Active probe: permissive HTTP methods advertised via OPTIONS",
        "low",
        "Firm",
        "/item",
    ),
    (
        "Active probe: permissive HTTP methods advertised via OPTIONS",
        "low",
        "Firm",
        "/search",
    ),
    (
        "Active probe: permissive HTTP methods advertised via OPTIONS",
        "low",
        "Firm",
        "/search",
    ),
    (
        "Active probe: permissive HTTP methods advertised via OPTIONS",
        "low",
        "Firm",
        "/transfer",
    ),
    (
        "Active probe: permissive HTTP methods advertised via OPTIONS",
        "low",
        "Firm",
        "/xml",
    ),
    // Once, though /board shows the marker to every later point too.
    (
        "Active probe: value of parameter msg appears stored",
        "medium",
        "Firm",
        "/board",
    ),
    ("Cross-origin resource sharing", "info", "Certain", "/board"),
    ("Cross-origin resource sharing", "info", "Certain", "/go"),
    ("Cross-origin resource sharing", "info", "Certain", "/item"),
    (
        "Cross-origin resource sharing",
        "info",
        "Certain",
        "/search",
    ),
    (
        "Cross-origin resource sharing",
        "info",
        "Certain",
        "/search",
    ),
    (
        "Cross-origin resource sharing",
        "info",
        "Certain",
        "/transfer",
    ),
    ("Cross-origin resource sharing", "info", "Certain", "/xml"),
    (
        "Cross-origin resource sharing: arbitrary origin trusted",
        "high",
        "Certain",
        "/board",
    ),
    (
        "Cross-origin resource sharing: arbitrary origin trusted",
        "high",
        "Certain",
        "/go",
    ),
    (
        "Cross-origin resource sharing: arbitrary origin trusted",
        "high",
        "Certain",
        "/item",
    ),
    (
        "Cross-origin resource sharing: arbitrary origin trusted",
        "high",
        "Certain",
        "/search",
    ),
    (
        "Cross-origin resource sharing: arbitrary origin trusted",
        "high",
        "Certain",
        "/search",
    ),
    (
        "Cross-origin resource sharing: arbitrary origin trusted",
        "high",
        "Certain",
        "/transfer",
    ),
    (
        "Cross-origin resource sharing: arbitrary origin trusted",
        "high",
        "Certain",
        "/xml",
    ),
    ("Cross-site request forgery", "medium", "Firm", "/transfer"),
    (
        "Cross-site scripting (reflected)",
        "high",
        "Certain",
        "/search",
    ),
    ("File path traversal", "high", "Firm", "/search"),
    ("HTTP TRACE method is enabled", "info", "Certain", "/"),
    ("HTTP response header injection", "high", "Certain", "/go"),
    (
        "Input returned in response (reflected)",
        "info",
        "Certain",
        "/board",
    ),
    (
        "Input returned in response (reflected)",
        "info",
        "Certain",
        "/go",
    ),
    (
        "Input returned in response (reflected)",
        "info",
        "Certain",
        "/search",
    ),
    (
        "Input returned in response (reflected)",
        "info",
        "Certain",
        "/search",
    ),
    (
        "Input returned in response (reflected)",
        "info",
        "Certain",
        "/search",
    ),
    // D-10: /board keeps msg and shows it again (burp.Zpwn).
    (
        "Input returned in response (stored)",
        "info",
        "Certain",
        "/board",
    ),
    ("Link manipulation (reflected)", "info", "Firm", "/go"),
    ("Open redirection (reflected)", "low", "Certain", "/go"),
    // The lab's database errors, which the quote probes bring out.
    ("SQL error message in response", "medium", "Firm", "/item"),
    ("SQL error message in response", "medium", "Firm", "/search"),
    ("SQL injection", "high", "Certain", "/item"),
    ("SQL injection", "high", "Certain", "/search"),
    (
        "Server-side template injection",
        "high",
        "Tentative",
        "/search",
    ),
    // One issue for both /search requests, Firm (Burp 52685,
    // qa/burp-captures-2026-12-11/spoofable-ip/).
    ("Spoofable client IP address", "info", "Firm", "/search"),
    ("XML external entity injection", "high", "Firm", "/xml"),
];

/// The Collaborator-backed checks register pending issues that carry the
/// probe they sent. The ids are made-up strings; the only traffic is to
/// the local server.
#[test]
fn collaborator_pending_issues_carry_their_probe() {
    crate::test_checks();
    let port = characterisation_server();
    let shared = net::Shared::new();
    let req = format!("GET /search?q=hello HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let slots = slots_for(req.as_bytes(), ScanSpeed::Normal, &Default::default());
    // "hello" reads as a host name: the bare domain and http:// (burp.Zbxl.Zu).
    assert_eq!(&slots[..4], ["#0:ext", "#0:ext1", "#0:xsd", "#0:xi"]);
    let oob: Vec<(String, String, String)> = slots
        .iter()
        .enumerate()
        .map(|(i, s)| (s.clone(), format!("tok{i}"), format!("tok{i}.oob.invalid")))
        .collect();
    let tok = |slot: &str| format!("tok{}", slots.iter().position(|s| s == slot).unwrap());
    let smtp = vec![SmtpOob {
        param: "q".into(),
        simple: ("smtpa".into(), "smtpa.oob.invalid".into()),
        enclosed: ("smtpb".into(), "smtpb.oob.invalid".into()),
    }];
    let mut e = entry("/search?q=hello", false, "");
    e.host = "127.0.0.1".into();
    e.port = port;
    e.req_raw = req.into_bytes().into();
    start_active_scan(shared.clone(), e, &oob, &smtp);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(180) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!shared.scan.is_busy(), "scan did not finish");
    let pending = shared.oob.pending();
    let get = |token: &str| {
        pending
            .iter()
            .find(|(t, _, _)| t == token)
            .unwrap_or_else(|| panic!("{token} not pending"))
    };
    let (ext, ext1, xsd, xi, cmd0, cmd3) = (
        tok("#0:ext"),
        tok("#0:ext1"),
        tok("#0:xsd"),
        tok("#0:xi"),
        tok("#0:cmd0"),
        tok("#0:cmd3"),
    );
    let needle = |t: &str| format!("{t}.oob.invalid");
    for (token, kind, needle) in [
        (ext.as_str(), None, needle(&ext)),
        (
            ext1.as_str(),
            None,
            format!("http://{}/?hello", needle(&ext1)),
        ),
        (xsd.as_str(), Some("DNS"), needle(&xsd)),
        (xi.as_str(), Some("DNS"), needle(&xi)),
        ("smtpa", Some("SMTP"), "smtpa.oob.invalid".to_string()),
        ("smtpb", Some("SMTP"), "smtpb.oob.invalid".to_string()),
        (cmd0.as_str(), Some("CNAME"), needle(&cmd0)),
        (cmd3.as_str(), Some("CNAME"), needle(&cmd3)),
    ] {
        let needle = needle.as_str();
        let (_, k, issue) = get(token);
        assert_eq!(*k, kind, "{token}");
        assert_eq!(issue.evidence.len(), 1, "{token}");
        let ev = &issue.evidence[0];
        assert!(
            String::from_utf8_lossy(&ev.request).contains(needle),
            "{token}: {}",
            String::from_utf8_lossy(&ev.request)
        );
        assert!(ev.response.is_some(), "{token}: response not attached");
    }
    assert_eq!(get(&xsd).2.type_id, issue_type_id("XML injection"));
    assert_eq!(
        get("smtpa").2.type_id,
        issue_type_id("SMTP header injection")
    );
    // burp.Zc99 at normal speed: replace, pipe, ampersand, combined.
    let cmds: Vec<_> = slots.iter().filter(|s| s.starts_with("#0:cmd")).collect();
    assert_eq!(cmds, ["#0:cmd0", "#0:cmd1", "#0:cmd2", "#0:cmd3"]);
    let cmd = &get(&cmd0).2;
    assert_eq!(
        (cmd.name.as_str(), cmd.sev.as_str(), cmd.confidence.as_str()),
        ("OS command injection", "high", "Firm")
    );
    assert!(
        String::from_utf8_lossy(&cmd.evidence[0].request).contains("nslookup"),
        "replace payload sent"
    );
}

/// Passive issues carry the audited exchange; the report shows stored
/// evidence and falls back to the history entry only without it.
#[test]
fn passive_issues_carry_their_exchange_as_evidence() {
    crate::test_checks();
    let e = entry("/page", false, &clean());
    let v = passive_check(&e);
    assert!(!v.is_empty());
    assert!(v.iter().all(|i| i.evidence.len() == 1
        && *i.evidence[0].request == *e.req_raw
        && i.evidence[0].response.as_deref() == e.resp_raw.as_deref()));

    let big = vec![b'a'; EVIDENCE_MAX_BYTES + 10];
    assert_eq!(
        ScanEvidence::new(&big, Some(&big[..])).request.len(),
        EVIDENCE_MAX_BYTES
    );
}

#[test]
fn insertion_points_follow_burp_order_and_cap() {
    let req = "POST /shop/cart/add?id=7 HTTP/1.1\r\nHost: h\r\nUser-Agent: UA/1\r\nX-Forwarded-For: 10.0.0.1\r\nCookie: _ga=GA1.2; sid=abc; AWSALB=zz; lang=en\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 5\r\n\r\nqty=2";
    let got: Vec<(IpKind, String)> = insertion_points(req)
        .into_iter()
        .map(|p| (p.kind, p.name))
        .collect();
    let want: Vec<(IpKind, &str)> = vec![
        (IpKind::Query, "id"),
        (IpKind::Body, "qty"),
        (IpKind::Cookie, "sid"),
        (IpKind::Cookie, "lang"),
        (IpKind::Header, "X-Forwarded-For"),
        (IpKind::ParamName(NameSite::Body), ""),
        (IpKind::ParamName(NameSite::Url), ""),
        (IpKind::Header, "User-Agent"),
        (IpKind::Header, "Referer"),
        (IpKind::PathFolder(0), "URL path folder 1"),
        (IpKind::PathFolder(1), "URL path folder 2"),
        (IpKind::PathFilename(2), "URL path filename"),
    ];
    assert_eq!(
        got,
        want.into_iter()
            .map(|(k, n)| (k, n.to_string()))
            .collect::<Vec<_>>()
    );
    // 40 URL parameters: the cap keeps the first 30 accepted points, so
    // the headers and path points (built last) fall off.
    let q: Vec<String> = (0..40).map(|i| format!("p{i}=v")).collect();
    let busy = format!(
        "GET /a/b?{} HTTP/1.1\r\nHost: h\r\nCookie: _ga=1; _gid=2\r\n\r\n",
        q.join("&")
    );
    let pts = insertion_points(&busy);
    assert_eq!(pts.len(), MAX_INSERTION_POINTS);
    assert!(pts.iter().all(|p| p.kind == IpKind::Query));
    assert_eq!(pts[29].name, "p29");
}

#[test]
fn query_insertion_point() {
    let req = "GET /s?q=shoes&page=2 HTTP/1.1\r\nHost: h\r\n\r\n";
    let ip = &insertion_points(req)[0];
    assert_eq!(
        (ip.kind.clone(), ip.name.as_str(), ip.value.as_str()),
        (IpKind::Query, "q", "shoes")
    );
    let r = inject_payload(req, ip, "a b&c");
    assert!(
        r.starts_with("GET /s?q=a%20b%26c&page=2 HTTP/1.1\r\n"),
        "{r}"
    );
}

#[test]
fn multipart_insertion_points_and_file_upload_part() {
    let body = "--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--XyZ\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"cv.pdf\"\r\nContent-Type: application/pdf\r\n\r\n%PDF-1\r\n--XyZ--\r\n";
    let req = format!(
        "POST /upload HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=XyZ\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let pts: Vec<InsertionPoint> = insertion_points(&req)
        .into_iter()
        .filter(|p| matches!(p.kind, IpKind::Multipart { .. }))
        .collect();
    assert_eq!(
        pts.len(),
        2,
        "a multipart body is not misread as a form body"
    );
    assert_eq!(
        (pts[0].name.as_str(), pts[0].value.as_str()),
        ("title", "hello")
    );
    assert_eq!(
        pts[0].kind,
        IpKind::Multipart {
            index: 0,
            filename: None
        }
    );
    assert_eq!(
        pts[1].kind,
        IpKind::Multipart {
            index: 1,
            filename: Some("cv.pdf".into())
        }
    );
    assert_eq!(pts[1].value, "%PDF-1");
    // A probe replaces the part content (raw) and restamps the length.
    let r = inject_payload(&req, &pts[0], "a'\"");
    let new_body = r.split_once("\r\n\r\n").unwrap().1;
    assert!(
        new_body.contains("name=\"title\"\r\n\r\na'\"\r\n--XyZ"),
        "{new_body}"
    );
    assert!(r.contains(&format!("Content-Length: {}\r\n", new_body.len())));
    // File-upload rewrite (burp.Ziqg.ZL): filename, part type and content.
    let r = with_multipart_part(
        &req,
        1,
        "<?php x ?>",
        Some("cv.pdfabc.php"),
        Some("text/plain"),
    );
    let new_body = r.split_once("\r\n\r\n").unwrap().1;
    assert!(
        new_body.contains(
            "filename=\"cv.pdfabc.php\"\r\nContent-Type: text/plain\r\n\r\n<?php x ?>\r\n--XyZ--"
        ),
        "{new_body}"
    );
    assert!(
        new_body.contains("name=\"title\"\r\n\r\nhello\r\n"),
        "other parts untouched"
    );
}

#[test]
fn cookie_insertion_point() {
    let req = "GET / HTTP/1.1\r\nHost: h\r\nCookie: _gat=1; sid=abc; theme=dark\r\n\r\n";
    let pts: Vec<InsertionPoint> = insertion_points(req)
        .into_iter()
        .filter(|p| p.kind == IpKind::Cookie)
        .collect();
    assert_eq!(
        pts.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
        vec!["sid", "theme"],
        "_gat is skip-listed"
    );
    let r = inject_payload(req, &pts[0], "x';y");
    assert!(
        r.contains("\r\nCookie: _gat=1; sid=x'%3By; theme=dark\r\n"),
        "{r}"
    );
}

#[test]
fn header_insertion_points() {
    let req = "GET /p HTTP/1.1\r\nHost: h\r\nUser-Agent: UA\r\nReferer: https://h/home\r\nX-Api-Version: 2\r\nAccept: */*\r\n\r\n";
    let hdrs: Vec<(String, String)> = insertion_points(req)
        .into_iter()
        .filter(|p| p.kind == IpKind::Header)
        .map(|p| (p.name, p.value))
        .collect();
    // Only X-* headers, User-Agent and Referer are fuzzed (no Host, Accept).
    assert_eq!(
        hdrs,
        vec![
            ("X-Api-Version".to_string(), "2".to_string()),
            ("User-Agent".to_string(), "UA".to_string()),
            ("Referer".to_string(), "https://h/home".to_string()),
        ]
    );
    let ua = InsertionPoint::new(IpKind::Header, "User-Agent", "UA");
    // Decoded for the header, but a CR/LF stays encoded: no new header line.
    let r = inject_payload(req, &ua, "a b\r\nX-Evil: 1");
    assert!(
        r.contains("\r\nUser-Agent: a b%0D%0AX-Evil: 1\r\n") && !r.contains("\r\nX-Evil:"),
        "{r}"
    );
    // Without a Referer, Burp synthesises one (Zuq.ZE) and the probe adds it.
    let bare = "GET /p HTTP/1.1\r\nHost: h\r\n\r\n";
    let rf = insertion_points(bare)
        .into_iter()
        .find(|p| p.name == "Referer")
        .unwrap();
    assert_eq!(rf.value, SYNTH_REFERER);
    assert!(
        inject(bare, &rf, "https://example.com/zz")
            .contains("\r\nReferer: https://example.com/zz\r\n")
    );
    // A header name with a multibyte char at byte 2 must not panic.
    assert!(
        !insertion_points("GET / HTTP/1.1\r\nHost: h\r\nXé-a: 1\r\n\r\n")
            .iter()
            .any(|p| p.name.starts_with('X'))
    );
}

#[test]
fn url_path_folder_and_filename_insertion_points() {
    let req = "GET /api/v1/users.json?x=1 HTTP/1.1\r\nHost: h\r\n\r\n";
    let pts: Vec<InsertionPoint> = insertion_points(req)
        .into_iter()
        .filter(|p| matches!(p.kind, IpKind::PathFolder(_) | IpKind::PathFilename(_)))
        .collect();
    assert_eq!(pts.len(), 3);
    assert_eq!(
        (pts[1].kind.clone(), pts[1].value.as_str()),
        (IpKind::PathFolder(1), "v1")
    );
    assert_eq!(
        (pts[2].kind.clone(), pts[2].value.as_str()),
        (IpKind::PathFilename(2), "users.json")
    );
    let r = inject_payload(req, &pts[1], "../x");
    assert!(
        r.starts_with("GET /api/..%2Fx/users.json?x=1 HTTP/1.1\r\n"),
        "{r}"
    );
    let r = inject(req, &pts[2], "users.jsonzz");
    assert!(
        r.starts_with("GET /api/v1/users.jsonzz?x=1 HTTP/1.1\r\n"),
        "{r}"
    );
    // Empty segments do not advance the folder number (burp.Zhjs.ZK).
    assert_eq!(path_insertion_points("//a/b")[0].0, "URL path folder 1");
}

#[test]
fn pooled_oob_hands_out_one_payload_per_slot_until_the_pool_is_dry() {
    crate::test_checks();
    let shared = Shared::new();
    let req = b"GET /a?x=1&y=2 HTTP/1.1\r\nHost: h\r\n\r\n";
    let slots = slots_for(req, ScanSpeed::Normal, &Default::default());
    assert!(slots.len() >= 2, "{slots:?}");
    // No pool (headless): nothing, and no waiting because nobody was asked.
    assert!(pooled_oob(&shared, req).is_empty());
    // Fewer payloads than slots: the first slots get them, the pool empties.
    shared.oob.stock([
        ("t1".into(), "t1.oast.test".into()),
        ("t2".into(), "t2.oast.test".into()),
    ]);
    let got = pooled_oob(&shared, req);
    assert_eq!(got.len(), 2);
    assert_eq!(
        got.iter().map(|(s, _, _)| s.clone()).collect::<Vec<_>>(),
        slots[..2].to_vec()
    );
    assert!(got.iter().all(|(_, t, d)| d.starts_with(t.as_str())));
    assert_eq!(shared.oob.pool_len(), 0);
    // A request without insertion points takes nothing.
    shared.oob.stock([("t3".into(), "t3.oast.test".into())]);
    assert!(pooled_oob(&shared, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").len() <= 1);
}

#[test]
fn oob_slots_cover_every_point_and_xml_oob_where_it_applies() {
    crate::test_checks();
    let req = b"GET /p?q=1 HTTP/1.1\r\nHost: h\r\n\r\n";
    // q (query), the URL parameter name (no out-of-band check runs on
    // it: Zibp.ZU, Zx8l, Zp7s), Referer (header), filename "p" (path).
    let cmd = |i: usize| (0..4).map(move |k| format!("#{i}:cmd{k}"));
    let sql = |i: usize| ["ms", "my", "ora"].map(|db| format!("#{i}:sql{db}"));
    let code = |i: usize| {
        (["jel", "spel", "spelh", "ognl", "fm", "vm", "th"].iter())
            .map(move |engine| format!("#{i}:tpl{engine}"))
            .chain([format!("#{i}:ssicmd"), format!("#{i}:xssb")])
    };
    // Each value gets the bare domain and http:// (burp.Zbxl.Zu at Normal).
    let want: Vec<String> = ["#0:ext", "#0:ext1", "#0:xsd", "#0:xi"]
        .iter()
        .map(|s| s.to_string())
        .chain(cmd(0))
        // The synthesised Referer value is a URL, so its check runs
        // Thorough (burp.Zxfo, Zibp.ZN): own scheme, http://, Http://.
        .chain([
            "#2:ext".to_string(),
            "#2:ext1".to_string(),
            "#2:ext2".to_string(),
        ])
        .chain(cmd(2))
        .chain(
            ["#3:ext", "#3:ext1", "#3:xsd", "#3:xi"]
                .iter()
                .map(|s| s.to_string()),
        )
        .chain(cmd(3))
        // Collaborator everywhere (burp.Zc7h), once per request.
        .chain(
            checks::EVERYWHERE_SLOTS
                .iter()
                .map(|s| format!("#host:ce:{s}")),
        )
        // The blind injection probes come last (#2223). No include is tried
        // in the Referer header.
        // A number is tried bare and quoted.
        .chain(["ms", "msq", "my", "myq", "ora", "oraq"].map(|db| format!("#0:sql{db}")))
        .chain(code(0))
        .chain(sql(2))
        .chain(code(2).filter(|s| !s.ends_with("ssicmd")))
        .chain(sql(3))
        .chain(code(3))
        .collect();
    let default = crate::scan_config::ScanConfig::default();
    assert_eq!(slots_for(req, ScanSpeed::Normal, &default), want);
    assert_eq!(
        slots_for(req, ScanSpeed::Fast, &default)
            .iter()
            .filter(|s| s.contains(":cmd"))
            .count(),
        3,
        "Fast: the combined payload only, one per point"
    );
    // Thorough adds Http:// and https:// (Zbxl.Zu); so does a URL-like
    // value at any speed (burp.Zxfo: Zibp.ZN forces Thorough).
    let ext = |r: &[u8], sp| {
        slots_for(r, sp, &default)
            .into_iter()
            .filter(|s| s.starts_with("#0:ext"))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ext(req, ScanSpeed::Thorough),
        ["#0:ext", "#0:ext1", "#0:ext2", "#0:ext3"]
    );
    assert_eq!(
        ext(
            b"GET /p?u=http://x.test/ HTTP/1.1\r\nHost: h\r\n\r\n",
            ScanSpeed::Normal
        ),
        ["#0:ext", "#0:ext1", "#0:ext2"],
        "own scheme, Http://, https://"
    );
    let oob = vec![
        ("#0:xi".to_string(), "t1".to_string(), "h1".to_string()),
        ("q".to_string(), "t0".to_string(), "h0".to_string()),
    ];
    let mut used = Vec::new();
    assert_eq!(
        oob_slot(&oob, 0, "q", "ext", &mut used).map(|x| x.1.as_str()),
        Some("t0"),
        "legacy name-keyed entry"
    );
    assert_eq!(oob_slot(&oob, 3, "q", "ext", &mut used), None, "used once");
    assert_eq!(
        oob_slot(&oob, 0, "q", "xi", &mut used).map(|x| x.1.as_str()),
        Some("t1")
    );
    assert_eq!(reflected_xss_severity(&IpKind::Header), "low");
    assert_eq!(reflected_xss_severity(&IpKind::Cookie), "medium");
    assert_eq!(reflected_xss_severity(&IpKind::Query), "high");
}

#[test]
fn same_origin_resolution_keeps_traffic_on_the_target() {
    assert_eq!(
        same_origin_path("/js/a.js", false, "h:8000", "/x/y").as_deref(),
        Some("/js/a.js")
    );
    assert_eq!(
        same_origin_path("a.js", false, "h:8000", "/x/y?q=1").as_deref(),
        Some("/x/a.js")
    );
    assert_eq!(
        same_origin_path("http://h:8000/z", false, "h:8000", "/").as_deref(),
        Some("/z")
    );
    assert_eq!(
        same_origin_path("//cdn.example/angular.js", false, "h:8000", "/"),
        None
    );
    assert_eq!(
        same_origin_path("https://h:8000/z", false, "h:8000", "/"),
        None,
        "other scheme is another origin"
    );
    let g = get_request_like(
        "POST /f HTTP/1.1\r\nHost: h\r\nCookie: s=1\r\nContent-Type: a/b\r\nContent-Length: 3\r\n\r\nx=1",
        "/view",
    );
    assert_eq!(g, "GET /view HTTP/1.1\r\nHost: h\r\nCookie: s=1\r\n\r\n");
}

#[test]
fn email_finder_follows_burp_zflt() {
    assert_eq!(
        find_emails("contact admin@example.com today"),
        vec!["admin@example.com".to_string()]
    );
    // Juice Shop's fake TLD is not on Burp's list.
    assert!(find_emails("{\"hint\":\"jwtn3d@juice-sh.op\"}").is_empty());
    // Single-letter labels are rejected (each label must be 2-63 long).
    assert!(find_emails("a@b.com").is_empty());
    assert!(find_emails("user@x.co.uk").is_empty());
    assert_eq!(
        find_emails("user@mail.co.uk"),
        vec!["user@mail.co.uk".to_string()]
    );
    // Addresses the request already carried are not disclosures.
    assert!(
        find_email_excluding(
            "hi bob@example.com",
            "POST / HTTP/1.1\r\n\r\nemail=bob@example.com"
        )
        .is_none()
    );
}

/// burp.Zp7s error-based: markers that only appear after "]]>><" is
/// appended; values with angle brackets and baseline markers are excluded.
#[test]
fn xml_injection_follows_zp7s() {
    let base = b"HTTP/1.1 200 OK\r\n\r\n<p>hello</p>".to_vec();
    let vuln = |p: &str| {
        Some(if p.ends_with("]]>><") {
            b"HTTP/1.1 500 Error\r\n\r\n<soap:Envelope><soap:Body>fault</soap:Body>".to_vec()
        } else {
            b"HTTP/1.1 200 OK\r\n\r\n<p>hello</p>".to_vec()
        })
    };
    let hit = run_xml_injection_check("bob", &base, 2, vuln, || Some(base.clone())).unwrap();
    assert!(hit.contains(&"soap:") && hit.contains(&"soap:body"));
    // Markers already in the baseline do not count.
    let soapy = b"HTTP/1.1 200 OK\r\n\r\n<soap:Body/>".to_vec();
    assert!(
        run_xml_injection_check(
            "bob",
            &soapy,
            2,
            |_| Some(soapy.clone()),
            || Some(soapy.clone())
        )
        .is_none()
    );
    // Values that already carry markup are skipped (Zp7s.ZQ).
    assert!(run_xml_injection_check("<a>", &base, 2, vuln, || Some(base.clone())).is_none());
    // Markers inside an ASP.NET viewstate are ignored (Zw4k.ZI).
    let vs = |_: &str| {
        Some(b"HTTP/1.1 200 OK\r\n\r\n<input name=\"__VIEWSTATE\" value=\"soap:body\">".to_vec())
    };
    assert!(run_xml_injection_check("bob", &base, 1, vs, || Some(base.clone())).is_none());
}

/// Cases probed against burp.Zh63.Zi (build 52685) with a 66-byte head.
#[test]
fn burp_sniffer_binary_gate() {
    crate::test_checks();
    let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n\r\n".to_vec();
    assert_eq!(head.len(), 66);
    let msg = |body: Vec<u8>| [head.clone(), body].concat();
    // 954-byte message: threshold 19 high bytes.
    let probe = |k: usize| {
        msg([
            b"{\"a\":\"".to_vec(),
            vec![b'x'; 880 - k],
            vec![0xE9; k],
            b"\"}".to_vec(),
        ]
        .concat())
    };
    assert!(!burp_sniff_unknown(&probe(18), 66));
    assert!(burp_sniff_unknown(&probe(19), 66));
    let u = "é".repeat(60);
    assert!(burp_sniff_unknown(
        &msg(format!("{{\"a\":\"{u}\"}}").into_bytes()),
        66
    ));
    assert!(burp_sniff_unknown(
        &msg(format!("<div>{u}</div>").into_bytes()),
        66
    ));
    assert!(!burp_sniff_unknown(
        &msg(format!("\n  <html><p>{u}</p></html>").into_bytes()),
        66
    ));
    assert!(!burp_sniff_unknown(
        &msg(format!("<!DOCTYPE html><p>{u}</p>").into_bytes()),
        66
    ));
    assert!(!burp_sniff_unknown(
        &msg(format!("<?xml version=\"1.0\"?><a>{u}</a>").into_bytes()),
        66
    ));
    // Juice Shop /rest/memories/ shape: emails behind a binary-gated JSON body are not reported.
    let body = format!(
        "{{\"data\":[{{\"caption\":\"{u}\",\"User\":{{\"email\":\"bjoern@owasp.org\"}}}}]}}"
    );
    let json: &[(&str, &str)] = &[("Content-Type", "application/json; charset=utf-8")];
    assert!(!has(
        &passive_check(&entry(
            "/rest/memories/",
            true,
            &resp("200 OK", json, &body)
        )),
        CH_EMAIL
    ));
    let short = "{\"User\":{\"email\":\"bjoern@owasp.org\"}}";
    assert!(has(
        &passive_check(&entry(
            "/rest/memories/",
            true,
            &resp("200 OK", json, short)
        )),
        CH_EMAIL
    ));
}

#[test]
fn crawl_links_resolve_same_origin_paths() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href=\"styles.css\">x</a><a href=\"/ftp/\">f</a><a href=\"https://evil.test/\">e</a><a href=\"../up?a=1#frag\">u</a><img src=\"http://127.0.0.1:3001/logo.png\">";
    let l = crate::crawl::crawl_links("http://127.0.0.1:3001", "/a/b/index.html", resp);
    assert_eq!(
        l,
        vec!["/a/b/styles.css", "/ftp/", "/a/up?a=1", "/logo.png"]
    );
    let listing = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href=\"./..\">up</a><a href=\".\">here</a>";
    assert_eq!(
        crate::crawl::crawl_links("http://h", "/ftp/quarantine", listing),
        vec!["/", "/ftp/"]
    );
    let js =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\nx.href=`a`;y.src=\"b.js\"";
    assert!(crate::crawl::crawl_links("http://h", "/main.js", js).is_empty());
}

#[test]
fn mime_checks_follow_burp_zf9p() {
    let names = |r: &[u8]| mime_issues(r).iter().map(|c| c.name).collect::<Vec<_>>();
    assert_eq!(
        names(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nok"),
        vec!["HTML does not specify charset"]
    );
    assert!(
        names(b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\nok").is_empty()
    );
    assert!(
        names(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<meta charset=\"UTF-8\">")
            .is_empty()
    );
    assert_eq!(
        names(b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=koi8-r\r\n\r\nok"),
        vec!["HTML uses unrecognized charset"]
    );
    assert_eq!(
        names(b"HTTP/1.1 200 OK\r\n\r\nok"),
        vec!["Content type is not specified"]
    );
    assert!(names(b"HTTP/1.1 302 Found\r\nContent-Type: text/html\r\n\r\nmoved").is_empty());
    assert_eq!(names(b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Type: application/json\r\n\r\n{}"), vec!["Multiple content types specified"]);
}

#[test]
fn card_scanner_follows_burp_zu0p() {
    assert_eq!(
        find_card("card 4111 1111 1111 1111 ok").as_deref(),
        Some("4111 1111 1111 1111")
    );
    assert_eq!(
        find_card("x=378282246310005;").as_deref(),
        Some("378282246310005")
    );
    // Glued to letters on either side: not a card (Burp's boundary rule).
    assert!(find_card("id4111111111111111").is_none());
    assert!(find_card("4111111111111111px").is_none());
    // Luhn-valid but no issuer prefix for the length.
    assert!(find_card(" 7992739871300000 ").is_none());
    // SVG path data from Juice Shop's main.js (a false positive before).
    assert!(
        find_card("`M504 256C504 119 393 8 256 8S8 119 8 256s111 248 248 248 248-111 248-248z`")
            .is_none()
    );
}

#[test]
fn non_burp_passive_issues_are_off_by_default() {
    crate::test_checks();
    let shared = net::Shared::new();
    let mut h = CLEAN_HEADERS.to_vec();
    h.push(("X-Powered-By", "Express"));
    let e = entry("/app", true, &resp("200 OK", &h, "<html></html>"));
    add_passive_issues(&shared, passive_check(&e));
    assert!(
        shared.issues.lock().is_empty(),
        "X-Powered-By is not a Burp issue"
    );
    assert!(is_burp_issue("Unencrypted communications"));
    assert!(is_burp_issue("TLS cookie without secure flag set"));
    assert!(!is_burp_issue("Referrer-Policy header not set"));
}

/// A guestbook for the stored-input tests: POST /comment appends `c`
/// to the comments (answering only "thanks"); GET /list shows them,
/// unless `post_only`, where only POST /search does (beside its own,
/// reflected `q`). Every request is counted.
fn guestbook(post_only: bool) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let h = hits.clone();
    let comments = std::sync::Arc::new(webprobe_support::sync::Mutex::new(Vec::<String>::new()));
    // One stored value, as a session field holds it (POST /prefs, GET /mine).
    let slot = std::sync::Arc::new(webprobe_support::sync::Mutex::new(String::from("hi")));
    // A session id used in a lookup that prints only a matching row
    // (POST /session, GET /row: DVWA high's SQL injection page).
    let sid = std::sync::Arc::new(webprobe_support::sync::Mutex::new(String::from("1")));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            h.fetch_add(1, Ordering::SeqCst);
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let n = s.read(&mut buf).unwrap_or(0);
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw).to_string();
                let done = text.find("\r\n\r\n").is_some_and(|hd| {
                    let cl = text[..hd]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    raw.len() >= hd + 4 + cl
                });
                if n == 0 || done {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&raw).to_string();
            let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
            let field = |name: &str| {
                body.split('&')
                    .find_map(|kv| kv.strip_prefix(name))
                    .map(|v| String::from_utf8_lossy(&pct_decode(&v.replace('+', " "))).to_string())
            };
            let list =
                |c: &Vec<String>| c.iter().map(|x| format!("<p>{x}</p>")).collect::<String>();
            let page = if head.starts_with("POST /comment") {
                if let Some(c) = field("c=") {
                    comments.lock().push(c);
                }
                Some("<html><body>thanks</body></html>".to_string())
            } else if head.starts_with("POST /welcome") {
                // Stored as above, and the answer leads to the page.
                if let Some(c) = field("c=") {
                    comments.lock().push(c);
                }
                None
            } else if head.starts_with("POST /prefs") {
                // Every submission replaces the one stored value with c,
                // whichever field the scanner changed.
                if let Some(c) = field("c=") {
                    *slot.lock() = c.split('&').next().unwrap_or("").to_string();
                }
                Some("<html><body>saved</body></html>".to_string())
            } else if head.starts_with("GET /greeting") {
                // The newest value is evaluated when all of it is one
                // expression, as in a template that is built from it.
                let last = comments.lock().last().cloned().unwrap_or_default();
                let sum = last
                    .strip_prefix("#{")
                    .and_then(|v| v.strip_suffix('}'))
                    .and_then(|v| v.split_once('*'))
                    .and_then(|(a, b)| Some(a.parse::<u64>().ok()? * b.parse::<u64>().ok()?));
                let shown = sum.map_or(last, |n| n.to_string());
                Some(format!("<html><body>Hello {shown}</body></html>"))
            } else if head.starts_with("POST /session") {
                if let Some(id) = field("id=") {
                    *sid.lock() = id.split('&').next().unwrap_or("").to_string();
                }
                Some("<html><body>Session ID updated</body></html>".to_string())
            } else if head.starts_with("GET /row") {
                let id = sid.lock().clone();
                Some(if id.matches('\'').count() % 2 == 1 {
                    "<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''' at line 1</body></html>".to_string()
                } else if id == "1" {
                    "<html><body><pre>ID: 1<br />First name: admin</pre></body></html>".to_string()
                } else {
                    "<html><body></body></html>".to_string()
                })
            } else if head.starts_with("GET /mine") {
                Some(format!("<html><body><p>{}</p></body></html>", slot.lock()))
            } else if head.starts_with("GET /recent") {
                // Only the eight newest comments, as a "latest" box does.
                let c = comments.lock();
                Some(format!(
                    "<html><body>{}</body></html>",
                    list(&c[c.len().saturating_sub(8)..].to_vec())
                ))
            } else if head.starts_with("GET /list") && !post_only {
                Some(format!(
                    "<html><body>{}</body></html>",
                    list(&comments.lock())
                ))
            } else if head.starts_with("GET /embed") {
                // Every stored comment in CSS, attribute, form-target and
                // link-target positions (the G.11 stored lab).
                let shown = comments
                    .lock()
                    .iter()
                    .map(|x| format!("<style>{x}</style><div data-x=\"{x}\"></div><form action=\"{x}\"></form><a href=\"{x}\">l</a><a href=\"/next?c={x}\">n</a>"))
                    .collect::<String>();
                Some(format!("<html><body>{shown}</body></html>"))
            } else if head.starts_with("GET /report") {
                // The newest comment goes into a query unescaped: an odd
                // number of quotes breaks it (the second-order SQL lab).
                let broken = comments
                    .lock()
                    .last()
                    .is_some_and(|c| c.matches('\'').count() % 2 == 1);
                Some(if broken {
                    "<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''' at line 1</body></html>".to_string()
                } else {
                    "<html><body>report ready</body></html>".to_string()
                })
            } else if head.starts_with("GET /lookup") {
                // The newest comment goes into `WHERE name = '<c>'`
                // unescaped and the page lists the matching rows (the
                // stored boolean SQL lab). A visit counter makes the page
                // change on every request.
                // The original comment "hi" matches its own row.
                let newest = comments
                    .lock()
                    .last()
                    .cloned()
                    .unwrap_or_else(|| "hi".into());
                // The query the app builds; a comment ends it. A side is a
                // quoted literal ('' escapes a quote) or digits; anything
                // else is a syntax error, which matches nothing.
                let sql = format!("{newest}'");
                let literal = |s: &str| -> Option<String> {
                    let s = s.trim();
                    match s.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
                        Some(inner) if !inner.replace("''", "").contains('\'') => {
                            Some(inner.replace("''", "'"))
                        }
                        Some(_) => None,
                        None => (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                            .then(|| s.to_string()),
                    }
                };
                let condition = sql.split_once(" or ").map(|(_, cond)| {
                    let cond = cond.split("-- ").next().unwrap_or(cond);
                    let (l, r) = cond.split_once('=').unwrap_or((cond, ""));
                    matches!((literal(l), literal(r)), (Some(a), Some(b)) if a == b)
                });
                let visits = comments.lock().len();
                let rows = if condition == Some(true) {
                    "<tr><td>alice</td></tr><tr><td>bob</td></tr><tr><td>hi</td></tr>"
                } else if newest == "hi" {
                    "<tr><td>hi</td></tr>"
                } else {
                    "<tr><td>No matching entries</td></tr>"
                };
                Some(format!(
                    "<html><body><p>visit {visits}</p><table>{rows}</table></body></html>"
                ))
            } else if head.starts_with("GET /widget") {
                // The newest comment as a JavaScript string that a
                // script writes into the page (the stored static
                // JavaScript analysis lab). `/widget-safe` only keeps it.
                let newest = comments.lock().last().cloned().unwrap_or_default();
                let use_it = if head.starts_with("GET /widget-safe") {
                    "window.kept = c;"
                } else {
                    "document.getElementById('o').innerHTML = c;"
                };
                Some(format!(
                    "<html><body><div id=o></div><script>var c = \"{newest}\"; {use_it}</script></body></html>"
                ))
            } else if head.starts_with("GET /decoded") {
                // The newest comment URL-decoded once more (the stored
                // suspicious input transformation lab).
                let shown = comments
                    .lock()
                    .last()
                    .map(|c| String::from_utf8_lossy(&pct_decode(c)).into_owned())
                    .unwrap_or_default();
                Some(format!("<html><body>{shown}</body></html>"))
            } else if head.starts_with("POST /search") {
                let q = field("q=").unwrap_or_default();
                let shown = if post_only {
                    list(&comments.lock())
                } else {
                    String::new()
                };
                Some(format!(
                    "<html><body><h1>Results for {q}</h1>{shown}</body></html>"
                ))
            } else {
                None
            };
            // GET /go redirects to the newest stored comment (the stored
            // open-redirection lab).
            let go = head
                .starts_with("GET /go")
                .then(|| comments.lock().last().cloned().unwrap_or_default())
                .or_else(|| {
                    head.starts_with("POST /welcome")
                        .then(|| "/greeting".to_string())
                });
            let resp = match page {
                Some(b) => format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                    b.len()
                ),
                None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string(),
            };
            let resp = match go {
                Some(to) => format!(
                    "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                ),
                None => resp,
            };
            let _ = s.write_all(resp.as_bytes());
        }
    });
    (port, hits)
}

fn guestbook_entry(port: u16, method: &str, path: &str, body: &str) -> HistEntry {
    let req = if body.is_empty() {
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    HistEntry {
        id: 1,
        method: method.into(),
        host: "127.0.0.1".into(),
        port,
        path: path.into(),
        req_raw: req.into_bytes().into(),
        ..Default::default()
    }
}

/// Run the entries as one task (one stored-input batch) and wait.
fn run_task(shared: &std::sync::Arc<Shared>, entries: Vec<HistEntry>) {
    crate::scan::register_task_ops();
    let id = crate::tasks::enqueue(shared, "stored", crate::tasks::TaskKind::Audit(entries));
    let t0 = std::time::Instant::now();
    while t0.elapsed() < std::time::Duration::from_secs(240) {
        let open = shared
            .tasks
            .lock()
            .iter()
            .find(|t| t.id == id)
            .is_some_and(|t| t.state.is_open());
        if !open && !shared.scan.is_busy() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("task did not finish");
}

/// The run of the newest task (#1428): a task keeps its run, stored-input
/// store included, until it is removed from the list.
fn last_task(shared: &Shared) -> std::sync::Arc<webprobe_scan_state::scan_run::TaskRun> {
    let id = shared
        .tasks
        .lock()
        .iter()
        .map(|t| t.id)
        .max()
        .expect("a task");
    shared.scan.task_run(id).expect("the task's run is kept")
}

fn issues_named(shared: &Shared, name: &str) -> Vec<ScanIssue> {
    shared
        .issues
        .lock()
        .iter()
        .filter(|i| i.name == name)
        .cloned()
        .collect()
}

/// D-10: input stored by POST /comment and shown by GET /list is
/// paired across the task's items (burp.Zml_), reported as Input
/// returned in response (stored) (burp.Zpwn / Zwfa), and stage A4 finds
/// the stored XSS by replaying GET /list after each payload.
#[test]
fn stored_input_pairs_across_items_and_stage_a4_finds_stored_xss() {
    crate::test_checks();
    let (port, _) = guestbook(false);
    let shared = Shared::new();
    run_task(
        &shared,
        vec![
            guestbook_entry(port, "POST", "/comment", "c=hi"),
            guestbook_entry(port, "GET", "/list", ""),
        ],
    );
    let pairs = last_task(&shared).stored.pairs();
    assert!(
        pairs.iter().any(|p| p.point.name == "c"
            && p.item.url().ends_with("/comment")
            && p.retrieval.url().ends_with("/list")),
        "pairs: {:?}",
        pairs
            .iter()
            .map(|p| (p.item.url(), p.point.name.clone(), p.retrieval.url()))
            .collect::<Vec<_>>()
    );
    let stored = issues_named(&shared, "Input returned in response (stored)");
    let s = stored
        .iter()
        .find(|i| i.path == "/comment")
        .expect("stored input issue");
    assert_eq!((s.sev.as_str(), s.confidence.as_str()), ("info", "Certain"));
    assert!(
        s.detail.starts_with(
            "The value of the <b>c</b> request parameter submitted to the URL http://127.0.0.1:"
        ),
        "{}",
        s.detail
    );
    assert!(
        s.detail
            .contains("/comment is copied into the response for the URL http://127.0.0.1:")
            && s.detail.contains("/list.<br><br>WebProbe has captured"),
        "{}",
        s.detail
    );
    assert_eq!(s.evidence.len(), 2, "injection and retrieval exchanges");
    let xss = issues_named(&shared, "Cross-site scripting (stored)");
    let x = xss
        .iter()
        .find(|i| i.path == "/comment")
        .expect("stored XSS from stage A4");
    assert!(x.detail.contains("\"GET /list HTTP/1.1\""), "{}", x.detail);
    // The stage's requests were counted (progress settles at the end).
    assert_eq!(
        shared.scan.run().total.load(Ordering::SeqCst),
        shared.scan.run().done.load(Ordering::SeqCst)
    );
}

/// The page that shows the stored input is audited before the request
/// that stores it. Nothing asks for the page again during the audit, so
/// the batch requests it once more at its end: the pair forms and stage
/// A4 runs on it, as when the items come in the other order.
#[test]
fn stored_input_pairs_when_the_retrieval_item_is_audited_first() {
    crate::test_checks();
    let (port, _) = guestbook(false);
    let shared = Shared::new();
    run_task(
        &shared,
        vec![
            guestbook_entry(port, "GET", "/list", ""),
            guestbook_entry(port, "POST", "/comment", "c=hi"),
        ],
    );
    let pairs = last_task(&shared).stored.pairs();
    assert!(
        pairs.iter().any(|p| p.point.name == "c"
            && p.item.url().ends_with("/comment")
            && p.retrieval.url().ends_with("/list")),
        "pairs: {:?}",
        pairs
            .iter()
            .map(|p| (p.item.url(), p.point.name.clone(), p.retrieval.url()))
            .collect::<Vec<_>>()
    );
    let stored = issues_named(&shared, "Input returned in response (stored)");
    let s = stored
        .iter()
        .find(|i| i.path == "/comment")
        .expect("stored input issue");
    assert!(
        s.detail.contains("/list.<br><br>WebProbe has captured"),
        "{}",
        s.detail
    );
    assert_eq!(s.evidence.len(), 2, "injection and retrieval exchanges");
    let xss = issues_named(&shared, "Cross-site scripting (stored)");
    assert!(
        xss.iter()
            .any(|i| i.path == "/comment" && i.detail.contains("\"GET /list HTTP/1.1\"")),
        "stored XSS from stage A4"
    );
    assert_eq!(
        shared.scan.run().total.load(Ordering::SeqCst),
        shared.scan.run().done.load(Ordering::SeqCst)
    );
}

/// The page shows only the newest entries. The token was stored early in
/// the audit of /comment and everything sent after it pushed it out, so
/// the batch puts each token back before it asks for the pages again: the
/// pair forms and stage A4 finds the stored XSS.
#[test]
fn stored_input_pairs_through_a_page_that_shows_only_the_newest_entries() {
    crate::test_checks();
    let (port, _) = guestbook(false);
    let shared = Shared::in_memory();
    run_task(
        &shared,
        vec![
            guestbook_entry(port, "POST", "/comment", "c=hi"),
            guestbook_entry(port, "GET", "/recent", ""),
        ],
    );
    let pairs = last_task(&shared).stored.pairs();
    assert!(
        pairs.iter().any(|p| p.point.name == "c"
            && p.item.url().ends_with("/comment")
            && p.retrieval.url().ends_with("/recent")),
        "pairs: {:?}",
        pairs
            .iter()
            .map(|p| (p.item.url(), p.point.name.clone(), p.retrieval.url()))
            .collect::<Vec<_>>()
    );
    assert!(
        issues_named(&shared, "Input returned in response (stored)")
            .iter()
            .any(|i| i.path == "/comment")
    );
    assert!(
        issues_named(&shared, "Cross-site scripting (stored)")
            .iter()
            .any(|i| i.path == "/comment"),
        "stored XSS from stage A4"
    );
}

/// The stored value is a single slot that every submission replaces
/// (a session field: DVWA high's session-input.php). Putting back the
/// token of c, then the token of d with c's original value, would leave
/// the original in the slot; each point is put back and looked for on
/// its own, so the pair forms.
#[test]
fn stored_input_pairs_through_a_single_slot_store() {
    crate::test_checks();
    let (port, _) = guestbook(false);
    let shared = Shared::in_memory();
    run_task(
        &shared,
        vec![
            guestbook_entry(port, "POST", "/prefs", "c=hi&d=x"),
            guestbook_entry(port, "GET", "/mine", ""),
        ],
    );
    let pairs = last_task(&shared).stored.pairs();
    assert!(
        pairs.iter().any(|p| p.point.name == "c"
            && p.item.url().ends_with("/prefs")
            && p.retrieval.url().ends_with("/mine")),
        "pairs: {:?}",
        pairs
            .iter()
            .map(|p| (p.item.url(), p.point.name.clone(), p.retrieval.url()))
            .collect::<Vec<_>>()
    );
}

/// A stored value that is never echoed but picks the row a page shows
/// (DVWA high's session-input.php and SQL injection page): with extra
/// checks on, the page changing with the value links the two, and the
/// second-order SQL injection check finds the error through it. Without
/// extra checks no pair forms.
#[test]
fn an_unechoed_stored_value_is_linked_by_influence() {
    crate::test_checks();
    for extras in [false, true] {
        let (port, _) = guestbook(false);
        let shared = Shared::in_memory();
        shared.scan_cfg.extra_checks.store(extras, Ordering::SeqCst);
        run_task(
            &shared,
            vec![
                guestbook_entry(port, "POST", "/session", "id=1"),
                guestbook_entry(port, "GET", "/row", ""),
            ],
        );
        let pairs = last_task(&shared).stored.pairs();
        let linked = pairs.iter().any(|p| {
            p.influence
                && p.point.name == "id"
                && p.item.url().ends_with("/session")
                && p.retrieval.url().ends_with("/row")
        });
        assert_eq!(linked, extras, "extras {extras}");
        let found = issues_named(&shared, "SQL injection (second order)");
        assert_eq!(
            !found.is_empty(),
            extras,
            "extras {extras}: {}",
            found.len()
        );
        assert!(
            issues_named(&shared, "Input returned in response (stored)").is_empty(),
            "an influence pair is not stored input"
        );
    }
}

/// A batch that stored nothing asks for nothing more at its end.
#[test]
fn a_batch_without_stored_input_sends_no_extra_requests() {
    let (port, hits) = guestbook(false);
    let shared = Shared::new();
    shared.scan.run().stored.open_batch();
    shared.scan.run().stored.add_item({
        let entry = guestbook_entry(port, "GET", "/list", "");
        webprobe_stored::stored::Item {
            req: String::from_utf8_lossy(&entry.req_raw).into_owned(),
            entry,
            host: "127.0.0.1".into(),
            port,
            https: false,
        }
    });
    crate::scan::run_stored_stage_claimed(&shared);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert!(!shared.scan.is_busy());
}

/// The G.11 stored families: input stored by POST /comment and embedded
/// by GET /embed in style/attribute/form/link positions is found by
/// stage A4's stored CSS, HPP, form-action and link-manipulation checks.
#[test]
fn stage_a4_finds_the_stored_g11_families() {
    let expect = [
        ("Link manipulation (stored)", "info", "Firm"),
        ("CSS injection (stored)", "medium", "Tentative"),
        (
            "Client-side HTTP parameter pollution (stored)",
            "low",
            "Tentative",
        ),
        ("Form action hijacking (stored)", "medium", "Tentative"),
    ];
    for (name, sev, confidence) in expect {
        let (port, _) = guestbook(false);
        let shared = Shared::new();
        let item = |method: &str, path: &str, body: &str| {
            let entry = guestbook_entry(port, method, path, body);
            webprobe_stored::stored::Item {
                req: String::from_utf8_lossy(&entry.req_raw).into_owned(),
                entry,
                host: "127.0.0.1".into(),
                port,
                https: false,
            }
        };
        let pair = webprobe_stored::stored::Pair {
            item: item("POST", "/comment", "c=hi"),
            point: InsertionPoint::new(IpKind::Body, "c", "hi"),
            retrieval: item("GET", "/embed", ""),
            injection: (vec![], None),
            influence: false,
        };
        let cx = checks::PairCtx::new(shared.clone(), pair);
        checks::STORED_CHECKS
            .iter()
            .find(|c| c.issue() == name)
            .unwrap()
            .run(&cx);

        let hits = issues_named(&shared, name);
        let h = hits
            .iter()
            .find(|i| i.path == "/comment")
            .unwrap_or_else(|| {
                panic!(
                    "{name} not reported: {:?}",
                    hits.iter().map(|i| i.path.clone()).collect::<Vec<_>>()
                )
            });
        assert_eq!(
            (h.sev.as_str(), h.confidence.as_str()),
            (sev, confidence),
            "{name}"
        );
        assert!(h.detail.contains("GET /embed"), "{name}: {}", h.detail);
    }
}

/// #1459: a page that lists every stored value inside one `<style>` element.
/// A stored breakout ends that element for all values behind it, so the check
/// of the style position has to look before the script injection check does.
#[test]
fn a_stored_breakout_does_not_hide_the_style_position() {
    let log = Arc::new(webprobe_support::sync::Mutex::new(Vec::<String>::new()));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = super::tests::lab_serve(listener, move |method, _, raw| {
        let mut log = log.lock();
        let body = if method == "POST" {
            let sent = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b);
            let value = sent.strip_prefix("c=").unwrap_or("");
            log.push(webprobe_support::util::url_decode(value));
            "saved".to_string()
        } else {
            let rules: Vec<String> = log.iter().map(|c| format!("p{{color:{c};}}")).collect();
            format!(
                "<html><head><style>{}</style></head></html>",
                rules.concat()
            )
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let shared = Shared::in_memory();
    let item = |method: &str, path: &str, body: &str| {
        let entry = guestbook_entry(port, method, path, body);
        webprobe_stored::stored::Item {
            req: String::from_utf8_lossy(&entry.req_raw).into_owned(),
            entry,
            host: "127.0.0.1".into(),
            port,
            https: false,
        }
    };
    let pair = webprobe_stored::stored::Pair {
        item: item("POST", "/theme", "c=red"),
        point: InsertionPoint::new(IpKind::Body, "c", "red"),
        retrieval: item("GET", "/page", ""),
        injection: (vec![], None),
        influence: false,
    };
    let cx = checks::PairCtx::new(shared.clone(), pair);
    for check in checks::STORED_CHECKS {
        check.run(&cx);
    }
    for name in ["CSS injection (stored)", "Cross-site scripting (stored)"] {
        assert_eq!(issues_named(&shared, name).len(), 1, "{name}");
    }
}

/// #1459: the same page with two fields that share its store. The breakout
/// stored through the first must not hide the style position of the second.
#[test]
fn a_breakout_stored_by_one_field_does_not_hide_another_fields_style_position() {
    let log = Arc::new(webprobe_support::sync::Mutex::new(Vec::<String>::new()));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = super::tests::lab_serve(listener, move |method, _, raw| {
        let mut log = log.lock();
        let body = if method == "POST" {
            let sent = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b);
            for (_, value) in sent.split('&').filter_map(|pair| pair.split_once('=')) {
                log.push(webprobe_support::util::url_decode(value));
            }
            "saved".to_string()
        } else {
            let rules: Vec<String> = log.iter().map(|c| format!("p{{color:{c};}}")).collect();
            format!(
                "<html><head><style>{}</style></head></html>",
                rules.concat()
            )
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    let shared = Shared::in_memory();
    let stored = &shared.scan.run().stored;
    let mut add = |method: &str, path: &str, body: &str| {
        let entry = guestbook_entry(port, method, path, body);
        stored.add_item(webprobe_stored::stored::Item {
            req: String::from_utf8_lossy(&entry.req_raw).into_owned(),
            entry,
            host: "127.0.0.1".into(),
            port,
            https: false,
        })
    };
    let form = add("POST", "/theme", "c=red&d=blue");
    let page = add("GET", "/page", "");
    for (name, value) in [("c", "red"), ("d", "blue")] {
        let token = stored.token(form, &InsertionPoint::new(IpKind::Body, name, value));
        assert_eq!(stored.observe(page, b"", token.as_bytes()).len(), 1);
    }
    checks::run_stored_stage(&shared, 0);
    for name in ["CSS injection (stored)", "Cross-site scripting (stored)"] {
        let found = issues_named(&shared, name);
        for field in ["c", "d"] {
            let of_field = |i: &&ScanIssue| i.insertion_point.split(' ').next() == Some(field);
            assert_eq!(found.iter().filter(of_field).count(), 1, "{name}: {field}");
        }
    }
}

/// Stage A4's stored open redirection: input stored by POST /comment
/// becomes the Location of GET /go. A retrieval page that only shows the
/// input (GET /list) is not a redirect.
#[test]
fn stage_a4_finds_stored_open_redirection() {
    let name = "Open redirection (stored)";
    let run = |retrieval: &str| {
        let (port, _) = guestbook(false);
        let shared = Shared::new();
        let item = |method: &str, path: &str, body: &str| {
            let entry = guestbook_entry(port, method, path, body);
            webprobe_stored::stored::Item {
                req: String::from_utf8_lossy(&entry.req_raw).into_owned(),
                entry,
                host: "127.0.0.1".into(),
                port,
                https: false,
            }
        };
        let pair = webprobe_stored::stored::Pair {
            item: item("POST", "/comment", "c=hi"),
            point: InsertionPoint::new(IpKind::Body, "c", "hi"),
            retrieval: item("GET", retrieval, ""),
            injection: (vec![], None),
            influence: false,
        };
        let cx = checks::PairCtx::new(shared.clone(), pair);
        checks::STORED_CHECKS
            .iter()
            .find(|c| c.issue() == name)
            .unwrap()
            .run(&cx);
        issues_named(&shared, name)
    };
    let hits = run("/go");
    let h = hits
        .iter()
        .find(|i| i.path == "/comment")
        .expect("stored open redirection");
    assert_eq!(
        (h.sev.as_str(), h.confidence.as_str()),
        ("medium", "Certain")
    );
    assert!(
        h.detail.contains("\"GET /go HTTP/1.1\"") && h.detail.contains("redirect to \"http"),
        "{}",
        h.detail
    );
    assert_eq!(h.evidence.len(), 2, "injection and retrieval exchanges");
    assert!(
        run("/list").is_empty(),
        "a page that shows the input does not redirect"
    );
}

/// A value stored by POST /comment is evaluated by GET /greeting when all of
/// it is an expression. GET /list shows it as it is.
#[test]
fn stage_a4_finds_stored_template_injection() {
    let name = "Server-side template injection";
    let run = |retrieval: &str, extra: bool| {
        // The form itself is the page: its answer redirects to the greeting.
        let own = retrieval == "/welcome";
        let (method, body) = if own { ("POST", "c=hi") } else { ("GET", "") };
        let store = if own { retrieval } else { "/comment" };
        let (port, hits) = guestbook(false);
        let shared = Shared::in_memory();
        shared.scan_cfg.extra_checks.store(extra, Ordering::SeqCst);
        let item = |method: &str, path: &str, body: &str| {
            let entry = guestbook_entry(port, method, path, body);
            webprobe_stored::stored::Item {
                req: String::from_utf8_lossy(&entry.req_raw).into_owned(),
                entry,
                host: "127.0.0.1".into(),
                port,
                https: false,
            }
        };
        let pair = webprobe_stored::stored::Pair {
            item: item("POST", store, "c=hi"),
            point: InsertionPoint::new(IpKind::Body, "c", "hi"),
            retrieval: item(method, retrieval, body),
            injection: (vec![], None),
            influence: false,
        };
        let cx = checks::PairCtx::new(shared.clone(), pair);
        checks::STORED_CHECKS
            .iter()
            .find(|c| c.id() == "active.server-side-template-injection-stored")
            .unwrap()
            .run(&cx);
        (issues_named(&shared, name), hits.load(Ordering::SeqCst))
    };
    let (found, _) = run("/greeting", true);
    assert_eq!(found.len(), 1);
    let h = &found[0];
    assert_eq!(
        (h.path.as_str(), h.sev.as_str(), h.confidence.as_str()),
        ("/comment", "high", "Firm")
    );
    assert!(
        h.detail.contains("\"#{") && h.detail.contains("\"GET /greeting HTTP/1.1\""),
        "{}",
        h.detail
    );
    assert_eq!(h.evidence.len(), 4, "two expressions, stored and shown");
    let (found, _) = run("/welcome", true);
    assert_eq!(found.len(), 1, "a form that leads to the page");
    assert_eq!(found[0].evidence.len(), 4);
    assert!(run("/list", true).0.is_empty(), "shown, not evaluated");
    assert_eq!(run("/greeting", false).1, 0, "one of WebProbe's own checks");
}

/// S-04, stored variant: a value stored by POST /comment comes back as a
/// JavaScript string in GET /widget, where a script writes it into the
/// page. Found by reading the script, only with static analysis on; a
/// page that keeps the string without using it raises nothing.
#[test]
fn stage_a4_finds_stored_dom_xss_by_static_analysis() {
    let name = "Cross-site scripting (stored DOM-based)";
    let run = |retrieval: &str, on: bool, seconds: u64| {
        let (port, _) = guestbook(false);
        let shared = Shared::new();
        {
            let slot = crate::scan_config::shared_config(&shared);
            let mut config = slot.lock();
            config.static_js = on;
            config.static_js_seconds = seconds;
        }
        let item = |method: &str, path: &str, body: &str| {
            let entry = guestbook_entry(port, method, path, body);
            webprobe_stored::stored::Item {
                req: String::from_utf8_lossy(&entry.req_raw).into_owned(),
                entry,
                host: "127.0.0.1".into(),
                port,
                https: false,
            }
        };
        let pair = webprobe_stored::stored::Pair {
            item: item("POST", "/comment", "c=hi"),
            point: InsertionPoint::new(IpKind::Body, "c", "hi"),
            retrieval: item("GET", retrieval, ""),
            injection: (vec![], None),
            influence: false,
        };
        let cx = checks::PairCtx::new(shared.clone(), pair);
        checks::STORED_CHECKS
            .iter()
            .find(|c| c.id() == "active.static-js-stored")
            .unwrap()
            .run(&cx);
        issues_named(&shared, name)
    };
    let hits = run("/widget", true, 30);
    assert_eq!(hits.len(), 1);
    let h = &hits[0];
    assert_eq!(h.path, "/comment");
    assert_eq!((h.sev.as_str(), h.confidence.as_str()), ("high", "Firm"));
    assert_eq!(h.type_id, 0x0020_0312);
    assert!(
        h.detail.contains("submitted in the")
            && h.detail.contains("\"GET /widget HTTP/1.1\"")
            && h.detail.contains("the value submitted in the request")
            && h.detail.contains("not confirmed"),
        "{}",
        h.detail
    );
    assert_eq!(h.evidence.len(), 2, "injection and retrieval exchanges");
    assert!(run("/widget", false, 30).is_empty(), "off unless turned on");
    assert!(run("/widget", true, 0).is_empty(), "no time, no analysis");
    assert!(
        run("/widget-safe", true, 30).is_empty(),
        "kept as a string but never written"
    );
    assert!(
        run("/list", true, 30).is_empty(),
        "shown in the page, not in a script"
    );
}

/// Stage A4's second-order SQL injection: a quote stored by POST /comment
/// breaks the query behind GET /report, two quotes do not. A retrieval
/// page that only shows the input (GET /list) raises nothing.
#[test]
fn stage_a4_finds_second_order_sql_injection() {
    let name = "SQL injection (second order)";
    let run = |retrieval: &str| {
        let (port, _) = guestbook(false);
        let shared = Shared::new();
        let item = |method: &str, path: &str, body: &str| {
            let entry = guestbook_entry(port, method, path, body);
            webprobe_stored::stored::Item {
                req: String::from_utf8_lossy(&entry.req_raw).into_owned(),
                entry,
                host: "127.0.0.1".into(),
                port,
                https: false,
            }
        };
        let pair = webprobe_stored::stored::Pair {
            item: item("POST", "/comment", "c=hi"),
            point: InsertionPoint::new(IpKind::Body, "c", "hi"),
            retrieval: item("GET", retrieval, ""),
            injection: (vec![], None),
            influence: false,
        };
        let cx = checks::PairCtx::new(shared.clone(), pair);
        checks::STORED_CHECKS
            .iter()
            .find(|c| c.issue() == name)
            .unwrap()
            .run(&cx);
        issues_named(&shared, name)
    };
    let hits = run("/report");
    let h = hits
        .iter()
        .find(|i| i.path == "/comment")
        .expect("second-order SQL injection");
    assert_eq!((h.sev.as_str(), h.confidence.as_str()), ("high", "Certain"));
    assert!(
        h.detail.contains("a database error message was returned in the response to the later request \"GET /report HTTP/1.1\"")
            && h.detail.contains("Two single quotes were then submitted and the error message disappeared."),
        "{}",
        h.detail
    );
    assert_eq!(h.evidence.len(), 2, "injection and retrieval exchanges");
    assert!(
        run("/list").is_empty(),
        "a page that shows the input has no SQL error, and the true and false conditions do not tell apart"
    );
    // The boolean half: no error anywhere, but the page behind GET /lookup
    // lists every row for a true condition and none for a false one.
    let hits = run("/lookup");
    let h = hits
        .iter()
        .find(|i| i.path == "/comment")
        .expect("stored boolean SQL injection");
    assert_eq!(
        (h.sev.as_str(), h.confidence.as_str()),
        ("high", "Tentative")
    );
    assert!(
        h.detail
            .contains("the later request \"GET /lookup HTTP/1.1\"")
            && h.detail.contains("consistently different"),
        "{}",
        h.detail
    );
    assert_eq!(
        h.evidence.len(),
        4,
        "injection and retrieval of each condition"
    );
}

#[test]
fn stored_g11_skips_unsafe_retrieval_and_stops_after_first_family_hit() {
    let (port, hits) = guestbook(false);
    let item = |method: &str, path: &str, body: &str| {
        let entry = guestbook_entry(port, method, path, body);
        webprobe_stored::stored::Item {
            req: String::from_utf8_lossy(&entry.req_raw).into_owned(),
            entry,
            host: "127.0.0.1".into(),
            port,
            https: false,
        }
    };
    let shared = Shared::new();
    let pair = |method: &str| webprobe_stored::stored::Pair {
        item: item("POST", "/comment", "c=hi"),
        point: InsertionPoint::new(IpKind::Body, "c", "hi"),
        retrieval: item(method, "/embed", ""),
        injection: (vec![], None),
        influence: false,
    };
    // Stored XSS has its own rule for the retrieval request.
    let others = || {
        let checks = checks::STORED_CHECKS.iter();
        checks.filter(|c| c.id() != "active.xss-stored")
    };
    // The four G.11 families are the first of them.
    let g11 = || others().take(4);
    assert!(g11().all(|c| c.id() != "active.open-redirection-stored"));
    for method in ["POST", "PUT", "DELETE"] {
        let cx = checks::PairCtx::new(shared.clone(), pair(method));
        for check in others() {
            check.run(&cx);
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "{method} retrieval sends nothing"
        );
    }
    let cx = checks::PairCtx::new(shared.clone(), pair("GET"));
    for check in g11() {
        check.run(&cx);
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "one injection and retrieval, no later families"
    );
    assert_eq!(shared.issues.lock().len(), 1);
    assert!(!cx.g11_allowed());
    let head = checks::PairCtx::new(shared, pair("HEAD"));
    assert!(head.g11_allowed(), "HEAD retrieval is a safe method");
}

/// The retrieval item may be a POST: only POST /search shows the stored
/// comments, so it is replayed, unmodified, after each payload
/// (burp.Zpqv.Z_). Its own `q` reflection is not stored input.
#[test]
fn a_post_can_be_the_retrieval_request_and_own_reflection_is_not_stored() {
    crate::test_checks();
    let (port, _) = guestbook(true);
    let shared = Shared::new();
    run_task(
        &shared,
        vec![
            guestbook_entry(port, "POST", "/comment", "c=hi"),
            guestbook_entry(port, "POST", "/search", "q=shoes"),
        ],
    );
    let pairs = last_task(&shared).stored.pairs();
    assert!(
        pairs
            .iter()
            .any(|p| p.point.name == "c" && p.retrieval.url().ends_with("/search"))
    );
    // q comes straight back in its own response only: never a pair.
    assert!(
        !pairs.iter().any(|p| p.point.name == "q"),
        "own reflection recorded as stored"
    );
    let xss = issues_named(&shared, "Cross-site scripting (stored)");
    let x = xss
        .iter()
        .find(|i| i.path == "/comment")
        .expect("stored XSS via the POST retrieval");
    assert!(
        x.detail.contains("\"POST /search HTTP/1.1\""),
        "{}",
        x.detail
    );
    assert!(
        !issues_named(&shared, "Input returned in response (stored)")
            .iter()
            .any(|i| i.path == "/search")
    );
}

/// No pair when the token never comes back; and the next scan starts
/// from an empty store.
#[test]
fn nothing_is_recorded_without_a_returned_token_and_scans_do_not_share_the_store() {
    crate::test_checks();
    let (port, _) = guestbook(false);
    let shared = Shared::new();
    // GET /list?x=1 stores nothing and echoes nothing.
    run_task(&shared, vec![guestbook_entry(port, "GET", "/list?x=1", "")]);
    assert!(last_task(&shared).stored.pairs().is_empty());
    assert!(issues_named(&shared, "Input returned in response (stored)").is_empty());
    // A scan that finds a pair, then one that cannot: the second sees
    // none of the first's pairs (the store is cleared at its start).
    run_task(
        &shared,
        vec![
            guestbook_entry(port, "POST", "/comment", "c=hi"),
            guestbook_entry(port, "GET", "/list", ""),
        ],
    );
    assert!(!last_task(&shared).stored.pairs().is_empty());
    let e = guestbook_entry(port, "GET", "/nothing?y=2", "");
    start_active_scan(shared.clone(), e, &[], &[]);
    assert!(
        shared
            .scan
            .wait_idle(Some(std::time::Duration::from_secs(120)))
    );
    assert!(
        shared.scan.run().stored.pairs().is_empty(),
        "a new scan clears the store"
    );
}

/// Stop during stage A4: the stage ends at the next send.
#[test]
fn stop_ends_the_stored_stage() {
    crate::test_checks();
    let (port, hits) = guestbook(false);
    let shared = Shared::new();
    run_task(
        &shared,
        vec![
            guestbook_entry(port, "POST", "/comment", "c=hi"),
            guestbook_entry(port, "GET", "/list", ""),
        ],
    );
    assert!(!last_task(&shared).stored.pairs().is_empty());
    // Run the stage again with a stop raised after a few of its requests.
    let before = hits.load(Ordering::SeqCst);
    let (task, h) = (last_task(&shared), hits.clone());
    let _in_task = net::enter_task_run(task.clone());
    let stopper = std::thread::spawn(move || {
        let t0 = std::time::Instant::now();
        while h.load(Ordering::SeqCst) < before + 3
            && t0.elapsed() < std::time::Duration::from_secs(20)
        {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        task.stop.store(true, Ordering::SeqCst);
        // Requests already counted when the stop was raised.
        h.load(Ordering::SeqCst)
    });
    shared.scan.run().stop.store(false, Ordering::SeqCst);
    checks::run_stored_stage(&shared, 0);
    let at_stop = stopper.join().unwrap();
    let after = hits.load(Ordering::SeqCst) - at_stop;
    assert!(
        after <= 1,
        "the stage kept sending after stop: {after} request(s) after it"
    );
}

// Characterization of the helper boundaries extracted by the hardening lanes.
#[test]
fn hardening_same_origin_rejects_cross_origin_and_non_network_links() {
    for url in [
        "",
        " #anchor ",
        "https://other.test/x",
        "http://h.test/x",
        "//h.test.evil/x",
        "javascript:alert(1)",
        "DATA:text/plain,x",
    ] {
        assert_eq!(
            same_origin_path(url, true, "h.test", "/dir/page"),
            None,
            "{url}"
        );
    }
    for (url, expected) in [
        (" HTTPS://H.TEST/a?q=1 ", "/a?q=1"),
        ("//h.test", "/"),
        ("child?q=2", "/dir/child?q=2"),
        ("/root", "/root"),
    ] {
        assert_eq!(
            same_origin_path(url, true, "h.test", "/dir/page?q=old").as_deref(),
            Some(expected),
            "{url}"
        );
    }
}

/// #1858: a link a check follows leads where a browser goes, and nowhere
/// else.
#[test]
fn followed_links_resolve_as_in_a_browser() {
    let mut wrong = Vec::new();
    for (link, want) in [
        ("?step=2", Some("/a/page?step=2")),
        ("/x#top", Some("/x")),
        ("next?b=1#top", Some("/a/next?b=1")),
        ("https://h.test:443/x", Some("/x")),
        ("//h.test:443/x", Some("/x")),
        ("https://h.test?x=1", Some("/?x=1")),
        ("https://h.test#top", Some("/")),
        ("HTTPS://H.Test/X", Some("/X")),
        // Dot segments, never above the root; a query keeps its own.
        ("../up/./x", Some("/up/x")),
        ("../../../x", Some("/x")),
        ("/b/../x?to=../y", Some("/x?to=../y")),
        ("https://h.test/b/../x", Some("/x")),
        ("..", Some("/")),
        // An address in the query is no address of the link.
        (
            "/go?next=https://evil.test/",
            Some("/go?next=https://evil.test/"),
        ),
        (
            "go?next=https://evil.test/",
            Some("/a/go?next=https://evil.test/"),
        ),
        // The host is what follows the user information.
        ("https://user:pw@h.test/x", Some("/x")),
        ("https://h.test@evil.test/x", None),
        ("https://h.test:443@evil.test/x", None),
        // A path that starts with two slashes is no other host.
        ("https://h.test//evil.test/x", Some("//evil.test/x")),
        // Browsers read a backslash as a slash.
        ("/\\evil.test/x", None),
        ("//evil.test/x", None),
        ("https://evil.test:443/x", None),
        ("https://h.test:8443/x", None),
        ("http://h.test/x", None),
        ("http://h.test:443/x", None),
        ("mailto:a@h.test", None),
        ("tel:123", None),
        ("blob:https://h.test/1", None),
        ("", None),
        ("  ", None),
        ("#top", None),
    ] {
        let got = same_origin_path(link, true, "h.test", "/a/page?q=old");
        if got.as_deref() != want {
            wrong.push((link, got, want));
        }
    }
    assert!(wrong.is_empty(), "link, got, want: {wrong:#?}");
}

/// #1858: the scanned origin as the Host header and the request spell it.
#[test]
fn followed_links_compare_origins_not_spellings() {
    let mut wrong = Vec::new();
    for (https, host, base, link, want) in [
        (true, "h.test:443", "/a", "https://h.test/x", Some("/x")),
        (false, "h.test", "/a", "http://h.test:80/x", Some("/x")),
        (false, "h.test:80", "/a", "//H.TEST/x", Some("/x")),
        (true, "h.test:80", "/a", "https://h.test/x", None),
        (
            true,
            "[::1]:8443",
            "/a/b",
            "https://[::1]:8443/x",
            Some("/x"),
        ),
        (
            true,
            "[::1]:443",
            "/a/b",
            "https://[0:0:0:0:0:0:0:1]/x",
            Some("/x"),
        ),
        (true, "[::1]:8443", "/a/b", "c", Some("/a/c")),
        (true, "[::1]:8443", "/a/b", "https://[::1]/x", None),
        (true, "[::1]:8443", "/a/b", "https://[::2]:8443/x", None),
        // No Host header, or one the URL standard has no form for.
        (false, "", "/a/b", "c", Some("/a/c")),
        (false, "", "/a/b", "/c", Some("/c")),
        (false, "", "/a/b", "http://a/c", None),
        (false, "[fe80::1%eth0]", "/a/b", "c", Some("/a/c")),
        // A request in absolute form, and one without a path.
        (false, "h.test", "http://h.test/a/b?q=1", "c", Some("/a/c")),
        (
            false,
            "h.test",
            "/a/b?u=http://o.test/p/q",
            "c",
            Some("/a/c"),
        ),
        (false, "h.test", "", "c", Some("/c")),
    ] {
        let got = same_origin_path(link, https, host, base);
        if got.as_deref() != want {
            wrong.push((host, base, link, got, want));
        }
    }
    assert!(wrong.is_empty(), "host, base, link, got, want: {wrong:#?}");
}

#[test]
fn hardening_get_request_keeps_session_but_removes_all_body_framing() {
    let req = "POST /old HTTP/1.0\r\nHost: h.test\r\nCookie: sid=abc\r\nAuthorization: Bearer token\r\ncOnTeNt-LeNgTh: 99\r\nCONTENT-TYPE: text/plain\r\ntransfer-encoding: chunked\r\nX-Custom: yes\r\n\r\nsecret-body";
    assert_eq!(
        get_request_like(req, "/next?q=1"),
        "GET /next?q=1 HTTP/1.1\r\nHost: h.test\r\nCookie: sid=abc\r\nAuthorization: Bearer token\r\nX-Custom: yes\r\n\r\n"
    );
}

#[test]
fn hardening_evidence_caps_each_message_and_clone_shares_storage() {
    let request = vec![b'q'; EVIDENCE_MAX_BYTES + 1];
    let response = vec![b'r'; EVIDENCE_MAX_BYTES + 7];
    let evidence = ScanEvidence::new(&request, Some(&response));
    assert_eq!(evidence.request.as_ref(), &request[..EVIDENCE_MAX_BYTES]);
    assert_eq!(
        evidence.response.as_deref(),
        Some(&response[..EVIDENCE_MAX_BYTES])
    );
    let cloned = evidence.clone();
    assert!(Arc::ptr_eq(&evidence.request, &cloned.request));
    assert!(Arc::ptr_eq(
        evidence.response.as_ref().unwrap(),
        cloned.response.as_ref().unwrap()
    ));
}

#[test]
fn hardening_evidence_distinguishes_missing_and_empty_response() {
    let missing = ScanEvidence::new(b"req", None);
    let empty = ScanEvidence::new(b"req", Some(b""));
    assert!(missing.response.is_none());
    assert_eq!(empty.response.as_deref(), Some(&b""[..]));
    assert_ne!(missing, empty);
}

#[test]
fn hardening_passive_body_slice_respects_header_boundary_and_cap() {
    let mut raw = b"HEAD".to_vec();
    raw.extend(vec![b'x'; MAX_BODY_SCAN + 20]);
    assert_eq!(body_slice(&raw, 4), &raw[4..4 + MAX_BODY_SCAN]);
    assert!(body_slice(&raw, raw.len() + 1).is_empty());
    assert!(body_slice(b"", 0).is_empty());
}

#[test]
fn hardening_binary_sniff_preserves_text_and_nul_window_contract() {
    assert!(!is_binary("Application/JSON; charset=utf-8", b"{\"a\":1}"));
    assert!(is_binary("image/png", b"text-like bytes"));
    let mut body = vec![b'a'; 1025];
    body[1024] = 0;
    assert!(!is_binary("text/plain", &body));
    body[1023] = 0;
    assert!(is_binary("text/plain", &body));
}

#[test]
fn entity_expansion_depth2_confirmed_by_depth3() {
    // The declarations: seed entity plus `depth` doublers (burp.Zgij.java:108-150).
    let d2 = entity_expansion_declarations("ab", "SEEDSEED", 2);
    assert_eq!(
        d2,
        "<!ENTITY ab0 \"SEEDSEED\"><!ENTITY ab1 \"&ab0;&ab0;\"><!ENTITY ab2 \"&ab1;&ab1;\">"
    );
    assert_eq!(
        entity_expansion_marker("SEEDSEED", 2),
        "SEEDSEED".repeat(4),
        "depth 2 is 2^2 copies"
    );
    assert_eq!(entity_expansion_marker("SEEDSEED", 3).len(), 8 * 8);

    // A lab parser that expands the entities of any probe it gets.
    let expanding = |body: &str| -> Option<String> {
        if body.contains("<!ENTITY ab3") {
            Some(format!("OK {}", entity_expansion_marker("SEEDSEED", 3)))
        } else if body.contains("<!ENTITY ab2") {
            Some(format!("OK {}", entity_expansion_marker("SEEDSEED", 2)))
        } else {
            Some("OK".into())
        }
    };
    let body = "<?xml version=\"1.0\"?><order><id>7</id></order>";
    let hit = run_entity_expansion_check(body, "ab", "SEEDSEED", expanding).unwrap();
    assert!(
        hit.0.contains("<!ENTITY ab3"),
        "the confirmation is at depth 3"
    );
    assert!(
        hit.0.contains("&ab3;"),
        "the insertion carries the top reference"
    );

    // A non-expanding parser never reports.
    assert!(run_entity_expansion_check(body, "ab", "SEEDSEED", |_| Some("OK".into())).is_none());

    // Depth 2 alone is not enough: without the depth-3 marker there is no report.
    let half = |body: &str| -> Option<String> {
        if body.contains("<!ENTITY ab2") && !body.contains("<!ENTITY ab3") {
            Some(format!("OK {}", entity_expansion_marker("SEEDSEED", 2)))
        } else {
            Some("OK".into())
        }
    };
    assert!(run_entity_expansion_check(body, "ab", "SEEDSEED", half).is_none());
}

#[test]
fn entity_expansion_probe_is_internal_and_finite() {
    // The DOCTYPE asks the parser for a finite, tiny expansion: an 8-byte
    // seed doubled `depth` times (2^depth copies, 64 bytes at depth 3).
    assert_eq!(entity_expansion_marker("12345678", 3).len(), 8 * 8);
    // Internal general entities only: no external entities, no parameter
    // entities, no external DTD subset, no timing anywhere in the probe.
    for depth in [2, 3] {
        let d = entity_expansion_declarations("xeeabcde", "12345678", depth);
        assert_eq!(d.matches("<!ENTITY ").count(), depth + 1);
        for banned in ["SYSTEM", "PUBLIC", "%", "<!ATTLIST", "<!ELEMENT", "http"] {
            assert!(
                !d.contains(banned),
                "depth {depth} must not contain {banned:?}: {d}"
            );
        }
        // The real doc start and the <id>7</id> value range.
        let probe = expansion_probe_at(
            "<?xml version=\"1.0\"?><order><id>7</id></order>",
            21,
            (32, 33),
            "xeeabcde",
            "12345678",
            depth,
        );
        assert!(probe.contains(&format!("&xeeabcde{depth};")));
        for banned in ["SYSTEM", "PUBLIC", "%"] {
            assert!(!probe.contains(banned), "probe must not contain {banned:?}");
        }
    }
}

/// Deterministic a-z0-9 strings for the suspicious input transformation
/// driver (Burp draws them from Zqq.ZR).
fn transform_rnd() -> impl FnMut(usize) -> String {
    let mut s: u64 = 0x2545_f491_4f6c_dd1d;
    move |n| {
        (0..n)
            .map(|_| {
                s = s
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                b"abcdefghijklmnopqrstuvwxyz0123456789"[(s >> 33) as usize % 36] as char
            })
            .collect()
    }
}

fn replace_bytes(b: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// A page showing the payload's bytes after `f`, in both placements.
fn transform_page(f: &dyn Fn(&[u8]) -> Vec<u8>, payload: &str) -> Vec<u8> {
    let bytes: Vec<u8> = payload.chars().map(|c| c as u32 as u8).collect();
    let mut r = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>".to_vec();
    r.extend(f(&bytes));
    r.extend_from_slice(b"</p>");
    r
}

/// burp.Zpfn: ASCII case-insensitive, entities decoded (Zpfn.Zl) unless
/// the HTML probe's matcher (Zpfn.Zj); a decoded byte must be below 0x80,
/// and `&nbsp;` is a plain space in net.portswigger.Zel.
#[test]
fn transformation_needle_matches_like_burp_zpfn() {
    let n = Needle::new(b"abc", true);
    assert_eq!(n.find(b"xxABCx", 0, 6), Some((2, 5)));
    assert_eq!(n.find(b"x&#97;bc", 0, 8), Some((1, 8)));
    assert_eq!(n.find(b"x&#x41;bc", 0, 9), Some((1, 9)));
    assert_eq!(n.find(b"x&AMP;abc", 0, 9), Some((6, 9)));
    assert_eq!(n.find(b"abx", 0, 3), None);
    assert_eq!(
        n.find(b"xxabc", 0, 4),
        None,
        "the range end bounds the match"
    );
    assert_eq!(
        n.find(b"abcxx", 1, 5),
        None,
        "the range start bounds it too"
    );
    assert_eq!(
        Needle::new(b"a b", true).find(b"a&NBSP;b", 0, 8),
        Some((0, 8))
    );
    assert_eq!(
        Needle::new(b"a\xe9b", true).find(b"a&eacute;b", 0, 10),
        None
    );
    let plain = Needle::new(b"abc", false);
    assert_eq!(plain.find(b"&#97;bc", 0, 7), None);
    assert_eq!(plain.find(b"xABC", 0, 4), Some((1, 4)));
}

/// burp.Zh_1: one byte between prefix and suffix that is not the decoded
/// character; a suffix that lost its first two characters with up to three
/// bytes between; entities between count as one byte.
#[test]
fn transformed_span_follows_burp_zh1() {
    let nd = |s: &str| Needle::new(s.as_bytes(), true);
    let (p, s) = ("pppppppppp", "ssssssssss");
    let span =
        |hay: &str| transformed_span(hay.as_bytes(), &nd(p), &nd(s), &nd(&s[2..]), s.len(), b'a');
    assert_eq!(span("<p>pppppppppp?ssssssssss</p>"), Some((3, 24)));
    assert_eq!(span("pppppppppp&lt;ssssssssss"), Some((0, 24)));
    assert_eq!(span("ppppppppppassssssssss"), None, "the decoded character");
    assert_eq!(span("ppppppppppAssssssssss"), None, "in any case");
    assert_eq!(span("pppppppppp&#65;ssssssssss"), None, "also as an entity");
    // The whole suffix with two bytes between: no match, and the
    // shortened suffix is not tried.
    assert_eq!(span("pppppppppp??ssssssssss"), None);
    assert_eq!(span("ppppppppppssssssssss"), None, "nothing between");
    assert_eq!(span("pppppppppp???ssssssss"), Some((0, 21)));
    assert_eq!(span("pppppppppp????ssssssss"), None);
    assert_eq!(
        span("ssssssssss?pppppppppp"),
        None,
        "the suffix follows the prefix"
    );
}

/// burp.Zeo6.Zw: each transformation is its own variant; invalid UTF-8
/// decoding replaces overlong decoding, and a plain echo raises nothing.
#[test]
fn transformation_driver_reports_each_burp_variant() {
    let run = |f: &dyn Fn(&[u8]) -> Vec<u8>| -> Vec<u8> {
        run_input_transformation_check(false, transform_rnd(), |p: &str, _| {
            Some(transform_page(f, p))
        })
        .iter()
        .map(|h| h.variant)
        .collect()
    };
    assert!(run(&|b| b.to_vec()).is_empty(), "a plain echo");
    assert_eq!(run(&|b| replace_bytes(b, b"%41", b"A")), [4]);
    assert_eq!(run(&|b| replace_bytes(b, b"%41", b"B")), [5]);
    assert_eq!(run(&|b| replace_bytes(b, b"\\\\", b"\\")), [6]);
    assert_eq!(run(&|b| replace_bytes(b, b"\\\\", b"/")), [7]);
    assert_eq!(run(&|b| replace_bytes(b, b"&#65;", b"A")), [8]);
    assert_eq!(run(&|b| replace_bytes(b, b"&#65;", b"#")), [9]);
    assert_eq!(run(&|b| replace_bytes(b, b"\xc1\x81", b"A")), [0]);
    assert_eq!(run(&|b| replace_bytes(b, b"\xc1\x81", b"?")), [1]);
    assert_eq!(
        run(&|b| replace_bytes(&replace_bytes(b, b"\xc1\x81", b"A"), b"\xc1\x01", b"A")),
        [2]
    );
    assert_eq!(
        run(&|b| replace_bytes(&replace_bytes(b, b"\xc1\x81", b"A"), b"\xc1\x01", b"?")),
        [0, 3]
    );
    // Several at once, in burp.Zm26 order.
    assert_eq!(
        run(&|b| replace_bytes(&replace_bytes(b, b"&#65;", b"A"), b"%41", b"A")),
        [4, 8]
    );
    // The invalid sequence goes out only after the overlong one decoded.
    let mut sent = Vec::new();
    let hits = run_input_transformation_check(false, transform_rnd(), |p: &str, _| {
        sent.push(p.to_string());
        Some(transform_page(&|b| replace_bytes(b, b"\xc1\x01", b"A"), p))
    });
    assert!(hits.is_empty());
    assert_eq!(
        sent.len(),
        5,
        "marker, overlong, URL, backslash, HTML: {sent:?}"
    );
    assert!(!sent.iter().any(|p| p.contains("\u{c1}\u{1}")));
    // The payload and the reflection the hit rests on.
    let hits = run_input_transformation_check(false, transform_rnd(), |p: &str, _| {
        Some(transform_page(&|b| replace_bytes(b, b"%41", b"A"), p))
    });
    let h = &hits[0];
    assert!(h.payload.contains("%41") && !h.append);
    assert_eq!(h.reflection, h.payload.replace("%41", "A"));
}

/// burp.Zm3o / Zr5j / Zp1_: a placement is probed only when its plain
/// marker comes back; the value is appended to only when allowed; the
/// overlong variant prefers the appended probe, the others the replacing one.
#[test]
fn transformation_driver_placements_follow_burp() {
    let url = |b: &[u8]| replace_bytes(b, b"%41", b"A");
    // Only the appended value comes back.
    let mut sent = Vec::new();
    let hits = run_input_transformation_check(true, transform_rnd(), |p: &str, append| {
        sent.push(append);
        Some(if append {
            transform_page(&url, p)
        } else {
            b"HTTP/1.1 200 OK\r\n\r\nnothing".to_vec()
        })
    });
    assert_eq!(
        hits.iter()
            .map(|h| (h.variant, h.append))
            .collect::<Vec<_>>(),
        [(4, true)]
    );
    assert_eq!(
        sent.iter().filter(|a| !**a).count(),
        1,
        "the replace marker only"
    );
    // No append: the replace placement alone.
    let mut sent = Vec::new();
    let hits = run_input_transformation_check(false, transform_rnd(), |p: &str, append| {
        sent.push(append);
        Some(transform_page(&url, p))
    });
    assert_eq!(hits.len(), 1);
    assert!(sent.iter().all(|a| !*a));
    // Nothing reflected: one marker per placement and no probe.
    let mut n = 0;
    let hits = run_input_transformation_check(true, transform_rnd(), |_: &str, _| {
        n += 1;
        Some(b"HTTP/1.1 200 OK\r\n\r\nnothing".to_vec())
    });
    assert!(hits.is_empty());
    assert_eq!(n, 2);
    // Both placements decode both: overlong from the appended probe, URL
    // from the replacing one.
    let both = |b: &[u8]| replace_bytes(&replace_bytes(b, b"\xc1\x81", b"A"), b"%41", b"A");
    let hits = run_input_transformation_check(true, transform_rnd(), |p: &str, _| {
        Some(transform_page(&both, p))
    });
    assert_eq!(
        hits.iter()
            .map(|h| (h.variant, h.append))
            .collect::<Vec<_>>(),
        [(0, true), (4, false)]
    );
}

/// burp.Zwvh.buildIssueDetail, verbatim, for the reflected and the stored
/// type; burp.Zwvh.ZB shows Burp's payload bytes as [0xNN].
#[test]
fn transformation_detail_is_burps_text() {
    let bold = "value of the <b>q</b> request parameter";
    let d = transformation_detail(
        0,
        bold,
        "q parameter",
        None,
        "abc\u{c1}\u{81}def",
        "abcAdef",
    );
    assert_eq!(
        d,
        "The application appears to decode overlong UTF-8 sequences when processing the value of the <b>q</b> request parameter, and echo the result in the response.<br><br>The payload <strong>abc[0xc1][0x81]def</strong> was submitted in the q parameter. This payload contains the overlong UTF-8 sequence [0xc1][0x81] corresponding to the character 'A'. The input was copied into the application's response as <strong>abcAdef</strong> indicating that the application decoded the overlong UTF-8 sequence as the character 'A'.<br><br>It might be possible to use this behavior to bypass input validation by submitting overlong UTF-8 encodings of any filtered characters."
    );
    let d = transformation_detail(
        7,
        "value of the <b>c</b> request parameter",
        "c parameter",
        Some(("http://h/comment", "http://h/list?a=1&b=<2>")),
        "abc\\\\ldef",
        "abc/ldef",
    );
    assert_eq!(
        d,
        "The application appears to process the value of the <b>c</b> request parameter, transform backslash escape sequences in an unexpected way, and echo the result in a later response.<br><br>The payload <strong>abc\\\\ldef</strong> submitted to the URL http://h/comment is copied into the response for the URL http://h/list?a=1&amp;b=&lt;2&gt;. This payload contains the '\\\\' sequence, which commonly represents an escaped backslash. The input was copied into the application's response as <strong>abc/ldef</strong>. This indicates that the application transformed the sequence in some unexpected way.<br><br>This behavior indicates that the application might be evaluating the input within some interpreted context, which might give rise to code injection or other issues. It might also be possible to cause the application to differently interpret characters from the start of any data that is concatenated onto the input, by finishing the payload with a single backslash character.<br><br>WebProbe has captured the first observed location where this stored input is returned. There might be other locations within the application where the same input is returned. To identify all such locations, perform a full crawl of the application and then do a global search for the highlighted value."
    );
    let concat = "<br><br>It might be possible to use this behavior to cause the application to differently interpret characters from the start of any data that is concatenated onto the input, by finishing the payload with the start of the multi-character sequence.";
    let unexpected =
        ". This indicates that the application transformed the sequence in some unexpected way.";
    let r = " The input was copied into the application's response as <strong>R</strong>";
    let cases: [(u8, String, String); 8] = [
        (1, "appears to process the B, transform overlong UTF-8 sequences in an unexpected way, and echo the result in the response.".into(), format!(". This payload contains the overlong UTF-8 sequence [0xc1][0x81] corresponding to the character 'A'.{r}{unexpected}{concat}")),
        (2, "appears to decode invalid UTF-8 sequences when processing the B, and echo the result in the response.".into(), format!(". This payload contains the invalid UTF-8 sequence [0xc1][0x01] corresponding to the character 'A'. The first byte [0xc1] indicates the start of a two-byte sequence, however the following byte [0x01] is not a valid continuation byte according to the UTF-8 specification.{r} indicating that the application decoded the invalid UTF-8 sequence as the character 'A'.<br><br>It might be possible to use this behavior to bypass input validation by submitting invalid UTF-8 encodings of any filtered characters. It might also be possible to cause the application to differently interpret characters from the start of any data that is concatenated onto the input, by finishing the payload with the start of the multi-character sequence.")),
        (3, "appears to process the B, transform invalid UTF-8 sequences in an unexpected way, and echo the result in the response.".into(), format!("following byte [0x01] is not a valid continuation byte according to the UTF-8 specification.{r}{unexpected}{concat}")),
        (4, "appears to URL-decode the B, and echo the result in the response.".into(), format!(". This payload contains the %41 sequence, corresponding to the character 'A'.{r} indicating that the application URL-decoded the sequence.<br><br>It might be possible to use this behavior to bypass input validation by submitting superfluous URL-encodings of any filtered characters.")),
        (5, "appears to process the B, transform URL-encoded data in an unexpected way, and echo the result in the response.".into(), format!(". This payload contains the %41 sequence, corresponding to the character 'A'.{r}{unexpected}{concat}")),
        (6, "appears to unescape backslash escape sequences when processing the B, and echo the result in the response.".into(), format!("{r} indicating that the application unescaped the '\\\\' sequence as '\\'.<br><br>This behavior indicates that the application might be evaluating the input within some interpreted context, which might give rise to code injection or other issues. It might also be possible to cause the application to differently interpret characters from the start of any data that is concatenated onto the input, by finishing the payload with a single backslash character.")),
        (8, "appears to HTML-decode the B, and echo the result in the response.".into(), format!(". This payload contains the HTML entity '&amp#65;' corresponding to the character 'A'.{r} indicating that the application HTML-decoded the entity.<br><br>It might be possible to use this behavior to bypass input validation by submitting HTML-encodings of any filtered characters.")),
        (9, "appears to process the B, transform HTML-encoded data in an unexpected way, and echo the result in the response.".into(), format!(". This payload contains the HTML entity '&amp#65;' corresponding to the character 'A'.{r}{unexpected}{concat}")),
    ];
    for (variant, opening, tail) in cases {
        let d = transformation_detail(variant, "B", "S", None, "P", "R");
        assert!(d.starts_with(&format!("The application {opening}<br><br>The payload <strong>P</strong> was submitted in the S")), "{variant}: {d}");
        assert!(d.ends_with(&tail), "{variant}: {d}");
    }
    assert_eq!(
        burp_html("a<b>\tc&d\u{e9}\r\nx"),
        "a&lt;b&gt; &nbsp;&nbsp;&nbsp;c&amp;d.<br>x"
    );
}

/// What the server receives for each payload: burp.Zc1o for query, body
/// and cookie values, burp.Zpap for path segments (so `%41` arrives as
/// `%2541` and [0xc1][0x81] as `%c1%81`), a header value as written;
/// bytes above 0x7f are not sent to the kinds built as UTF-8 text.
#[test]
fn transformation_payloads_reach_the_server_as_burp_encodes_them() {
    let get = "GET /p/seg?q=v HTTP/1.1\r\nHost: h\r\nCookie: c=v\r\nX-H: v\r\n\r\n";
    let place = |ip: &InsertionPoint, payload: &str, append: bool| {
        checks::transformation_request(get, ip, payload, append)
    };
    let q = InsertionPoint::new(IpKind::Query, "q", "v");
    let line = |r: Option<String>| r.unwrap().lines().next().unwrap().to_string();
    assert_eq!(line(place(&q, "%41", false)), "GET /p/seg?q=%2541 HTTP/1.1");
    assert_eq!(
        line(place(&q, "x\u{c1}\u{81}y", true)),
        "GET /p/seg?q=vx%c1%81y HTTP/1.1"
    );
    assert_eq!(
        line(place(&q, "x\u{c1}\u{1}y", false)),
        "GET /p/seg?q=x%c1%01y HTTP/1.1"
    );
    assert_eq!(
        line(place(&q, "\\\\", false)),
        "GET /p/seg?q=%5c%5c HTTP/1.1"
    );
    assert_eq!(
        line(place(&q, "&#65;", false)),
        "GET /p/seg?q=%26%2365%3b HTTP/1.1"
    );
    let path = InsertionPoint::new(IpKind::PathFolder(0), "URL path folder 1", "p");
    assert_eq!(
        line(place(&path, "%41", false)),
        "GET /%2541/seg?q=v HTTP/1.1"
    );
    let cookie = InsertionPoint::new(IpKind::Cookie, "c", "v");
    assert!(
        place(&cookie, "%41", true)
            .unwrap()
            .contains("Cookie: c=v%2541\r\n")
    );
    let header = InsertionPoint::new(IpKind::Header, "X-H", "v");
    let h = place(&header, "x%41y", false).unwrap();
    assert!(h.contains("X-H: x%41y\r\n"), "{h}");
    assert_eq!(place(&header, "\u{c1}\u{81}", false), None);
    let post = "POST /f HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\na=v";
    let body = InsertionPoint::new(IpKind::Body, "a", "v");
    let b = checks::transformation_request(post, &body, "%41", true).unwrap();
    assert!(b.ends_with("\r\n\r\na=v%2541"), "{b}");
    // The value it is appended to stays as the request wrote it (#1837).
    let post = post.replace("a=v", "a=x+y%2B%E6%97%A5");
    let body = insertion_points(&post)
        .into_iter()
        .find(|p| p.kind == IpKind::Body)
        .unwrap();
    let b = checks::transformation_request(&post, &body, "%41", true).unwrap();
    assert!(b.ends_with("\r\n\r\na=x+y%2B%E6%97%A5%2541"), "{b}");
    let json = "POST /j HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"a\":\"v\"}";
    let jp = InsertionPoint::new(IpKind::Json(vec!["a".into()]), "a", "v");
    assert_eq!(
        checks::transformation_request(json, &jp, "\u{c1}\u{81}", false),
        None
    );
    let j = checks::transformation_request(json, &jp, "\\\\", false).unwrap();
    assert!(j.ends_with("{\"a\":\"\\\\\\\\\"}"), "{j}");
    // burp.Zm3o.ZK: appended to a non-empty value, never to a name.
    assert!(checks::transformation_appends(&q));
    assert!(!checks::transformation_appends(&InsertionPoint::new(
        IpKind::Query,
        "q",
        ""
    )));
    assert!(!checks::transformation_appends(&InsertionPoint::new(
        IpKind::ParamName(NameSite::Url),
        "1",
        "1"
    )));
    // burp.Zeo6.Zh: every kind, but not the server-side skip list.
    let check = checks::POINT_CHECKS
        .iter()
        .find(|c| c.id() == "active.suspicious-input-transformation")
        .unwrap();
    assert!(check.server_side() && check.applies_to(&header) && check.applies_to(&jp));
}

/// Stage A4's stored suspicious input transformation: input stored by POST
/// /comment and URL-decoded once more by GET /decoded. A retrieval page
/// that only shows the input (GET /list) raises nothing.
#[test]
fn stage_a4_finds_stored_suspicious_input_transformation() {
    let name = "Suspicious input transformation (stored)";
    let run = |retrieval: &str| {
        let (port, _) = guestbook(false);
        let shared = Shared::new();
        let item = |method: &str, path: &str, body: &str| {
            let entry = guestbook_entry(port, method, path, body);
            webprobe_stored::stored::Item {
                req: String::from_utf8_lossy(&entry.req_raw).into_owned(),
                entry,
                host: "127.0.0.1".into(),
                port,
                https: false,
            }
        };
        let pair = webprobe_stored::stored::Pair {
            item: item("POST", "/comment", "c=hi"),
            point: InsertionPoint::new(IpKind::Body, "c", "hi"),
            retrieval: item("GET", retrieval, ""),
            injection: (vec![], None),
            influence: false,
        };
        let cx = checks::PairCtx::new(shared.clone(), pair);
        checks::STORED_CHECKS
            .iter()
            .find(|c| c.issue() == name)
            .unwrap()
            .run(&cx);
        issues_named(&shared, name)
    };
    let hits = run("/decoded");
    assert_eq!(
        hits.len(),
        1,
        "{:?}",
        hits.iter().map(|i| i.detail.clone()).collect::<Vec<_>>()
    );
    let h = &hits[0];
    assert_eq!(
        (h.path.as_str(), h.sev.as_str(), h.confidence.as_str()),
        ("/comment", "info", "Firm")
    );
    assert!(
        h.detail.starts_with("The application appears to URL-decode the value of the <b>c</b> request parameter, and echo the result in a later response.<br><br>The payload <strong>")
            && h.detail.contains("</strong> submitted to the URL http://127.0.0.1:")
            && h.detail.contains("/comment is copied into the response for the URL http://127.0.0.1:")
            && h.detail.contains("/decoded. This payload contains the %41 sequence, corresponding to the character 'A'.")
            && h.detail.ends_with("<br><br>WebProbe has captured the first observed location where this stored input is returned. There might be other locations within the application where the same input is returned. To identify all such locations, perform a full crawl of the application and then do a global search for the highlighted value."),
        "{}",
        h.detail
    );
    assert_eq!(h.evidence.len(), 2, "injection and retrieval exchanges");
    assert!(run("/list").is_empty(), "a page that only shows the input");
}

/// A page that shows what another page stored is not blamed on a parameter
/// of its own.
#[test]
fn a_value_stored_by_another_page_is_not_this_parameters() {
    crate::test_checks();
    let (port, _) = guestbook(false);
    let shared = Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if !["active.light-probes", "active.stored-echo"].contains(&id) {
            cfg.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    let audit = |method: &str, path: &str, body: &str| {
        let entry = guestbook_entry(port, method, path, body);
        crate::scan::start_active_scan(shared.clone(), entry, &[], &[]);
        let t0 = std::time::Instant::now();
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(60) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!shared.scan.is_busy(), "scan did not finish");
    };
    audit("POST", "/comment", "c=hi");
    audit("GET", "/list?page=1", "");
    let stored: Vec<_> = shared
        .issues
        .lock()
        .iter()
        .filter(|i| i.name.contains("stored"))
        .map(|i| (i.path.clone(), i.name.clone(), i.insertion_point.clone()))
        .collect();
    assert!(
        stored.iter().all(|(path, ..)| path != "/list"),
        "{stored:?}"
    );
}

/// Dashboard task cards count their own findings: an issue reported while a
/// scan runs belongs to that scan's task (0 for a scan outside the queue),
/// and one reported with no scan running belongs to none (the live audit).
#[test]
fn issues_are_attributed_to_the_scan_that_reported_them() {
    let shared = net::Shared::in_memory();
    let issue = |name: &str| ScanIssue {
        name: name.into(),
        sev: "low".into(),
        ..Default::default()
    };
    let id_of = |name: &str| {
        shared
            .issues
            .lock()
            .iter()
            .find(|i| i.name == name)
            .map(|i| i.id)
            .unwrap()
    };
    add_issues(&shared, vec![issue("no scan running")]);
    {
        let _scan = webprobe_scan_state::scan_run::try_claim(&shared.scan).unwrap();
        shared.scan.running_task.store(7, Ordering::SeqCst);
        add_issues(&shared, vec![issue("task seven")]);
        shared.scan.running_task.store(0, Ordering::SeqCst);
        add_issues(&shared, vec![issue("direct scan")]);
    }
    let owners = issue_owners(&shared);
    assert_eq!(owners.get(&id_of("no scan running")), None);
    assert_eq!(owners.get(&id_of("task seven")), Some(&7));
    assert_eq!(owners.get(&id_of("direct scan")), Some(&0));
    clear_issue_owners(&shared);
    assert!(issue_owners(&shared).is_empty());
}

/// #1105 review: a Collaborator finding belongs to the scan that embedded
/// the payload, also when its interaction arrives after that scan ended
/// and while another runs.
#[test]
fn a_late_collaborator_finding_belongs_to_the_scan_that_sent_the_payload() {
    use webprobe_collab::collaborator::{DnsInteraction, Interaction, InteractionDetail};
    let shared = net::Shared::in_memory();
    let base = ScanIssue {
        host: "127.0.0.1:1".into(),
        path: "/".into(),
        ..Default::default()
    };
    {
        let _scan = webprobe_scan_state::scan_run::try_claim(&shared.scan).unwrap();
        shared.scan.running_task.store(7, Ordering::SeqCst);
        shared.oob.register("tok7".to_string(), None, base.clone());
        shared.scan.running_task.store(0, Ordering::SeqCst);
    }
    shared.oob.register("tokidle".to_string(), None, base);
    let dns = |id, token: &str| Interaction {
        id,
        at: 0,
        source: "127.0.0.1".into(),
        token: Some(token.into()),
        detail: InteractionDetail::Dns(DnsInteraction {
            qname: format!("{token}.oob.invalid"),
            qtype: 1,
            raw_query: Vec::new(),
        }),
    };
    // Another scan runs when the interactions arrive.
    let _scan = webprobe_scan_state::scan_run::try_claim(&shared.scan).unwrap();
    shared.scan.running_task.store(9, Ordering::SeqCst);
    assert_eq!(
        match_oob_interactions(&shared, &[dns(1, "tok7"), dns(2, "tokidle")]),
        2
    );
    let owners = issue_owners(&shared);
    let issues = shared.issues.lock().clone();
    assert_eq!(issues.len(), 2);
    assert_eq!(owners.get(&issues[0].id), Some(&7), "the sending scan's");
    assert_eq!(owners.get(&issues[1].id), None, "sent outside a scan");
}

/// A page that prints the request URL echoes the payload URL-encoded. The
/// boolean checks compare responses with the payload's echo removed, in
/// whichever form it comes back, so an echo alone is no finding.
#[test]
fn url_encoded_echo_of_a_boolean_payload_is_not_xpath_injection() {
    use crate::scan::checks::{strip_reflection, xpath_boolean_detection, xpath_boolean_pairs};
    let page = |echo: &str| {
        let body = format!("<html><body>hello /item?id={echo}</body></html>");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    };
    // Every echo form leaves the same response behind.
    let payload = "1 and true()";
    let clean = strip_reflection(&page(""), payload);
    for echo in [
        "1 and true()",
        "1%20and%20true()",
        "1+and+true()",
        "1%20and%20true%28%29",
        "1%20and%20true%28%29".to_lowercase().as_str(),
    ] {
        assert_eq!(
            String::from_utf8_lossy(&strip_reflection(&page(echo), payload)),
            String::from_utf8_lossy(&clean),
            "echo form {echo}"
        );
    }
    // HTML escapers write a quote in several ways.
    let quoted = "bob' and true() and 'x'='x";
    let clean = strip_reflection(&page(""), quoted);
    for echo in [
        "bob&#39; and true() and &#39;x&#39;=&#39;x",
        "bob&#x27; and true() and &#x27;x&#x27;=&#x27;x",
        "bob&apos; and true() and &apos;x&apos;=&apos;x",
    ] {
        assert_eq!(
            String::from_utf8_lossy(&strip_reflection(&page(echo), quoted)),
            String::from_utf8_lossy(&clean),
            "echo form {echo}"
        );
    }
    // A server that only echoes the URL-encoded value is not injectable.
    let echo_server = |p: &str| Some(page(&encode_query_payload(p)));
    let found = xpath_boolean_detection(
        Some(&page("1")),
        webprobe_variations::Accuracy::from_u8(1),
        "1",
        &xpath_boolean_pairs("1", false),
        echo_server,
    );
    assert!(found.is_none(), "an echo was reported as XPath injection");
}

/// A scan started outside the task queue (the REST API, headless) runs even
/// when an earlier cancelled scan left the stop flag set.
#[test]
fn crawl_and_audit_runs_after_a_cancelled_scan_left_the_stop_flag_set() {
    crate::test_checks();
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { break };
            let mut buf = [0u8; 8192];
            let _ = s.read(&mut buf);
            let body = "<html><body>page</body></html>";
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    let shared = Arc::new(net::Shared::in_memory());
    shared.scan.run().stop.store(true, Ordering::SeqCst);
    crawl_and_audit(
        &shared,
        &[format!("http://127.0.0.1:{port}/page?id=1")],
        true,
    );
    assert!(
        shared
            .scan
            .wait_idle(Some(std::time::Duration::from_secs(60)))
    );
    let paths: Vec<String> = crate::net::tool_rows(&shared)
        .into_iter()
        .map(|e| e.path)
        .collect();
    assert!(
        paths.iter().filter(|p| p.starts_with("/page")).count() > 1,
        "the page was not audited: {paths:?}"
    );
}

/// #1031 acceptance: auditing a request with two parameters records both
/// insertion points, and both phases end Done.
#[test]
fn an_audit_records_its_phases_and_insertion_points() {
    crate::test_checks();
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = vec![0u8; 16384];
            let _ = s.read(&mut buf);
            let body = "<html><body>ok</body></html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let shared = net::Shared::in_memory();
    let req = format!("GET /p?alpha=1&beta=2 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 28\r\n\r\n<html><body>ok</body></html>";
    let entry = HistEntry {
        mime_memo: Default::default(),
        item_uuid: None,
        id: 31,
        ts: 0,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        https: false,
        path: "/p?alpha=1&beta=2".into(),
        status: "200".into(),
        resp_len: 28,
        req_raw: req.into_bytes().into(),
        resp_raw: Some(resp.as_bytes().to_vec().into()),
        note: None,
        highlight: None,
        audited: false,
        params: true,
        edited: false,
        orig_req: None,
        orig_resp: None,
        extension: String::new(),
        title: String::new(),
        cookies: String::new(),
        listener_port: 0,
        ip: String::new(),
        diffs: None,
        source: Default::default(),
        timing: None,
    };
    audit_requests(&shared, vec![entry]);
    let record = audit_record::AuditRecords::of(&shared)
        .get(31)
        .expect("recorded");
    assert_eq!(record.passive, Some(audit_record::Phase::Done));
    assert_eq!(record.active, Some(audit_record::Phase::Done));
    for name in ["alpha", "beta"] {
        assert!(
            record.points.iter().any(|p| p.contains(name)),
            "{name} not in {:?}",
            record.points
        );
    }
}

/// #1153 acceptance: New scan > Crawl adds the pages it finds to the site
/// map, and no audit request reaches the origin.
#[test]
fn a_crawl_only_scan_fills_the_site_map_and_audits_nothing() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(webprobe_support::sync::Mutex::new(Vec::<String>::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { break };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0u8; 8192];
            let n = s.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            let target = head
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_string();
            log.lock().push(target.clone());
            let body = if target == "/" {
                "<html><body><a href=\"/a?id=1\">a</a> <a href=\"/b\">b</a></body></html>"
            } else {
                "<html><body>page</body></html>"
            };
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    let shared = Arc::new(net::Shared::in_memory());
    // A static crawl: no browser is started.
    crate::scan_config::shared_config(&shared)
        .lock()
        .crawl
        .engine = "none".into();
    crawl_only(&shared, &[format!("http://127.0.0.1:{port}/")]);
    assert!(
        shared
            .scan
            .wait_idle(Some(std::time::Duration::from_secs(60)))
    );
    let mapped: Vec<String> = shared
        .crawl
        .items
        .snapshot()
        .iter()
        .map(|e| e.path.clone())
        .collect();
    for path in ["/", "/a?id=1", "/b"] {
        assert!(
            mapped.iter().any(|p| p == path),
            "{path} not in the site map: {mapped:?}"
        );
    }
    let requests = seen.lock().clone();
    // A crawl looks for an API definition too.
    let mut definitions = webprobe_analysis::burp_checks::openapi_paths(false);
    definitions.extend(crate::scan::GRAPHQL_PATHS);
    let crawl = [
        "/",
        "/a?id=1",
        "/b",
        "/robots.txt",
        "/sitemap.xml",
        "/favicon.ico",
    ];
    assert!(
        (requests.iter().map(String::as_str))
            .all(|r| crawl.contains(&r) || definitions.contains(&r)),
        "an audit request reached the origin: {requests:?}"
    );
}

/// #1154 acceptance: a scan with login credentials logs in through the
/// site's form and reaches a page behind the login; the crawled requests
/// carry the session, so the audit replays them logged in.
#[test]
fn a_scan_with_login_credentials_reaches_a_page_behind_the_login() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { break };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got);
                if let Some(h) = text.find("\r\n\r\n") {
                    let len = text[..h]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if got.len() >= h + 4 + len {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&got).into_owned();
            let target = req
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_string();
            let logged_in = req
                .lines()
                .any(|l| l.to_ascii_lowercase().starts_with("cookie:") && l.contains("sid=ok"));
            let page = |body: &str| {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            };
            let resp = match target.as_str() {
                "/" => page("<html><body><a href=\"/login\">Log in</a></body></html>"),
                "/login" => page(
                    "<html><body><form method=\"post\" action=\"/session\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"t0k\">\
                     <input type=\"text\" name=\"username\">\
                     <input type=\"password\" name=\"password\">\
                     </form></body></html>",
                ),
                "/session"
                    if req.ends_with("csrf=t0k&username=alice&password=pw") =>
                {
                    "HTTP/1.1 302 Found\r\nLocation: /account\r\nSet-Cookie: sid=ok; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                }
                "/account" | "/account/settings" if logged_in => page(
                    "<html><body>secret area <a href=\"/account/settings\">settings</a></body></html>",
                ),
                "/account" | "/account/settings" => {
                    "HTTP/1.1 302 Found\r\nLocation: /login\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                }
                _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
            };
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let shared = Arc::new(net::Shared::in_memory());
    {
        let slot = crate::scan_config::shared_config(&shared);
        let mut c = slot.lock();
        c.crawl.engine = "none".into();
        c.crawl.login = Some(crate::crawl_login::LoginCredentials {
            username: "alice".into(),
            password: "pw".into(),
        });
    }
    crawl_only(&shared, &[format!("http://127.0.0.1:{port}/")]);
    let items = shared.crawl.items.snapshot();
    let settings = items
        .iter()
        .find(|e| e.path == "/account/settings")
        .unwrap_or_else(|| {
            panic!(
                "the page behind the login was not reached: {:?}",
                items
                    .iter()
                    .map(|e| (&e.path, &e.status))
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(settings.status, "200");
    assert!(
        String::from_utf8_lossy(&settings.req_raw).contains("sid=ok"),
        "the crawled request carries the session for the audit"
    );
    // The session was this scan's only.
    assert!(
        crate::crawl_login::with_session(
            &shared,
            b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            "127.0.0.1",
            false
        ) == b"GET / HTTP/1.1\r\n\r\n".to_vec()
    );
}

/// scanner.audit_optimization.maintain_session: a session that expires
/// during an item's audit is noticed after the item (its request now gets
/// the login page), the scan logs in again and audits the item once more
/// with the new session. With the setting off it logs in once only.
#[test]
fn a_session_lost_during_the_audit_is_restored() {
    crate::test_checks();
    use std::io::{Read, Write};
    use std::sync::atomic::AtomicUsize;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let logins = Arc::new(AtomicUsize::new(0));
    let used = Arc::new(webprobe_support::sync::Mutex::new(
        std::collections::HashMap::<String, usize>::new(),
    ));
    let fresh_sid_seen = Arc::new(AtomicUsize::new(0));
    {
        let (logins, used, fresh) = (logins.clone(), used.clone(), fresh_sid_seen.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&got);
                    if let Some(h) = text.find("\r\n\r\n") {
                        let len = text[..h]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if got.len() >= h + 4 + len {
                            break;
                        }
                    }
                }
                let req = String::from_utf8_lossy(&got).into_owned();
                let target = req
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                let path = target.split('?').next().unwrap_or("/").to_string();
                let sid = req
                    .lines()
                    .filter(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                    .find_map(|l| l.split("sid=").nth(1))
                    .map(|v| v.split(';').next().unwrap_or("").trim().to_string());
                // A session is good for 4 requests to the account page.
                let logged_in = path == "/account"
                    && sid.as_ref().is_some_and(|sid| {
                        let mut used = used.lock();
                        let n = used.entry(sid.clone()).or_insert(0);
                        *n += 1;
                        let real = sid.len() > 1 && sid[1..].bytes().all(|b| b.is_ascii_digit());
                        if real && sid != "s1" {
                            fresh.fetch_add(1, Ordering::SeqCst);
                        }
                        sid.starts_with('s') && *n <= 4
                    });
                let page = |body: &str| {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let login_page = page(
                    "<html><body><form method=\"post\" action=\"/session\">\
                     <input type=\"text\" name=\"username\">\
                     <input type=\"password\" name=\"password\">\
                     </form></body></html>",
                );
                let resp = match path.as_str() {
                    "/" => page("<html><body><a href=\"/login\">Log in</a></body></html>"),
                    "/login" => login_page,
                    "/session" if req.ends_with("username=alice&password=pw") => {
                        let n = logins.fetch_add(1, Ordering::SeqCst) + 1;
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: /account?q=1\r\nSet-Cookie: sid=s{n}; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    }
                    "/account" if logged_in => page("<html><body>your account</body></html>"),
                    "/account" => login_page,
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string(),
                };
                let _ = s.write_all(resp.as_bytes());
            }
        });
    }
    let run = |maintain: bool| {
        logins.store(0, Ordering::SeqCst);
        used.lock().clear();
        fresh_sid_seen.store(0, Ordering::SeqCst);
        let shared = Arc::new(net::Shared::in_memory());
        {
            let slot = crate::scan_config::shared_config(&shared);
            let mut c = slot.lock();
            c.crawl.engine = "none".into();
            c.maintain_session = maintain;
            c.crawl.login = Some(crate::crawl_login::LoginCredentials {
                username: "alice".into(),
                password: "pw".into(),
            });
            for (id, ..) in crate::scan::check_catalogue() {
                if id != "active.xpath-injection" {
                    c.disabled_checks.insert(id.into());
                }
            }
        }
        crawl_and_audit(&shared, &[format!("http://127.0.0.1:{port}/")], false);
        let restored = shared
            .events
            .lock()
            .iter()
            .any(|l| l.contains("scan.session.restored"));
        (
            restored,
            logins.load(Ordering::SeqCst),
            fresh_sid_seen.load(Ordering::SeqCst),
        )
    };
    let (restored, n, fresh) = run(true);
    assert!(restored, "the lost session was noticed");
    assert!(n >= 2, "logged in again ({n} logins)");
    assert!(fresh > 0, "the item was audited again with the new session");
    let (restored, n, fresh) = run(false);
    assert!(
        !restored && n == 1 && fresh == 0,
        "off: {restored} {n} {fresh}"
    );
}

/// #851: a second scan of the same items in the same project audits them
/// again (a new Burp scan task does): it sends about as many probes as the
/// first, not none.
#[test]
fn a_second_scan_of_the_same_items_audits_them_again() {
    crate::test_checks();
    let (port, hits) = guestbook(false);
    let shared = Shared::in_memory();
    let items = || {
        vec![
            guestbook_entry(port, "POST", "/comment", "c=hi"),
            guestbook_entry(port, "GET", "/list", ""),
        ]
    };
    run_task(&shared, items());
    let first = hits.swap(0, Ordering::SeqCst);
    run_task(&shared, items());
    let second = hits.load(Ordering::SeqCst);
    assert!(first > 10, "first scan probes: {first}");
    assert!(
        second * 2 >= first,
        "the second scan sent {second} requests, the first {first}"
    );
}

/// #851: the same for Crawl and audit: a second run from the same start URL
/// in the same project crawls and audits again.
#[test]
fn a_second_crawl_and_audit_of_the_same_start_url_audits_again() {
    crate::test_checks();
    let (port, hits) = guestbook(false);
    let shared = Shared::in_memory();
    let start = vec![format!("http://127.0.0.1:{port}/list")];
    crate::scan::crawl_and_audit(&shared, &start, false);
    let first = hits.swap(0, Ordering::SeqCst);
    crate::scan::crawl_and_audit(&shared, &start, false);
    let second = hits.load(Ordering::SeqCst);
    assert!(first > 5, "first run requests: {first}");
    assert!(
        second * 2 >= first,
        "the second run sent {second} requests, the first {first}"
    );
}

/// #1428: a scan started inside a task's run works for that run. Its
/// progress lands on the task's run, the scan threads see it through the
/// send context, and the default run is left alone.
#[test]
fn a_scan_started_in_a_task_run_counts_on_that_run() {
    crate::test_checks();
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = vec![0u8; 16384];
            let _ = s.read(&mut buf);
            let body = "<html><body>ok</body></html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let shared = net::Shared::in_memory();
    let task = shared.scan.open_task_run(99);
    let req = format!("GET /p?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let entry = HistEntry {
        mime_memo: Default::default(),
        item_uuid: None,
        id: 1,
        ts: 0,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        https: false,
        path: "/p?q=1".into(),
        status: "200".into(),
        resp_len: 0,
        req_raw: req.into_bytes().into(),
        resp_raw: None,
        note: None,
        highlight: None,
        audited: false,
        params: true,
        edited: false,
        orig_req: None,
        orig_resp: None,
        extension: String::new(),
        title: String::new(),
        cookies: String::new(),
        listener_port: 0,
        ip: String::new(),
        diffs: None,
        source: Default::default(),
        timing: None,
    };
    {
        let _in_task = net::enter_task_run(task.clone());
        assert!(std::sync::Arc::ptr_eq(&shared.scan.run(), &task));
        start_active_scan(shared.clone(), entry, &[], &[]);
    }
    assert!(task.is_busy(), "the scan holds the task's run");
    assert!(!shared.scan.default_run().is_busy(), "not the default run");
    assert!(
        task.wait_idle(Some(std::time::Duration::from_secs(90))),
        "scan did not finish"
    );
    assert!(!shared.scan.is_busy());
    assert!(
        task.done.load(Ordering::SeqCst) > 0,
        "the scan's progress is counted on the task's run"
    );
    assert_eq!(
        shared.scan.default_run().done.load(Ordering::SeqCst),
        0,
        "the default run is untouched"
    );
}

/// #1185: a response with a non-markup type is not rendered, with or
/// without nosniff; markup types and a missing or empty type may be.
#[test]
fn a_stated_type_that_is_no_markup_is_not_rendered() {
    let r = |h: &str| format!("HTTP/1.1 200 OK\r\n{h}Content-Length: 0\r\n\r\n");
    assert_eq!(
        unrendered_media_type(
            r("Content-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n")
                .as_bytes()
        )
        .as_deref(),
        Some("text/plain")
    );
    assert_eq!(
        unrendered_media_type(
            r("Content-Type: application/json\r\nx-content-type-options:  NOSNIFF \r\n").as_bytes()
        )
        .as_deref(),
        Some("application/json")
    );
    assert_eq!(
        unrendered_media_type(r("Content-Type: text/plain\r\n").as_bytes()).as_deref(),
        Some("text/plain")
    );
    for ct in [
        "*/*",
        "unknown/unknown",
        "text",
        "multipart/x-mixed-replace; boundary=b",
        "text/html",
        "application/xhtml+xml",
        "image/svg+xml",
        "text/xml",
    ] {
        let h = format!("Content-Type: {ct}\r\nX-Content-Type-Options: nosniff\r\n");
        assert_eq!(unrendered_media_type(r(&h).as_bytes()), None, "{ct}");
    }
    assert_eq!(
        unrendered_media_type(r("X-Content-Type-Options: nosniff\r\n").as_bytes()),
        None,
        "no Content-Type: the browser picks the type"
    );
}

/// #1185 end to end: the same raw reflection is High on an HTML page and
/// Information on a text/plain preview.
#[test]
fn reflected_xss_on_a_plain_text_response_is_information() {
    crate::test_checks();
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 8192];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let text = String::from_utf8_lossy(&raw).to_string();
            let target = text.split_whitespace().nth(1).unwrap_or("/").to_string();
            let (path, query) = target.split_once('?').unwrap_or((&target, ""));
            let q = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("q="))
                .map(|v| String::from_utf8_lossy(&pct_decode(&v.replace('+', " "))).to_string())
                .unwrap_or_default();
            let (ct, body) = if path == "/preview" {
                ("text/plain; charset=utf-8", q)
            } else {
                ("text/html", format!("<html><body><p>{q}</p></body></html>"))
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let scan = |path: &str| {
        let shared = net::Shared::in_memory();
        let mut e = entry(&format!("{path}?q=hello"), false, "");
        e.host = "127.0.0.1".into();
        e.port = port;
        e.req_raw = format!("GET {path}?q=hello HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .into_bytes()
            .into();
        start_active_scan(shared.clone(), e, &[], &[]);
        let t0 = std::time::Instant::now();
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(120) {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(!shared.scan.is_busy(), "scan of {path} did not finish");
        let issues = shared.issues.lock();
        let names: Vec<_> = issues
            .iter()
            .map(|i| (i.name.clone(), i.sev.clone()))
            .collect();
        issues
            .iter()
            .find(|i| i.name == "Cross-site scripting (reflected)" && i.detail.contains("q "))
            .map(|i| (i.sev.clone(), i.confidence.clone(), i.detail.clone()))
            .unwrap_or_else(|| panic!("no reflected XSS on {path}: {names:?}"))
    };
    let (sev, conf, detail) = scan("/preview");
    assert_eq!(
        (sev.as_str(), conf.as_str()),
        ("info", "Certain"),
        "{detail}"
    );
    assert!(detail.contains("text/plain"), "{detail}");
    let (sev, _, detail) = scan("/page");
    assert_eq!(sev, "high", "{detail}");
    assert!(!detail.contains("However"), "{detail}");
}

/// F-05 (#1299) end to end on loopback, through the plain-audit path
/// (`scan --request`, `audit_requests`): the pooled payloads come from a
/// local Collaborator whose SMTP listener runs, the audit gets Burp's SMTP
/// pairs from the pool, a contact form relays the injected BCC to that
/// listener, and matching the interactions raises SMTP header injection.
#[test]
fn smtp_header_injection_end_to_end_on_the_local_smtp_listener() {
    crate::test_checks();
    use std::io::{Read, Write};
    let mut collab = webprobe_collab::collaborator::CollaboratorState::new();
    let smtp_port = collab.start_smtp_on(0).expect("SMTP listener");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = vec![0u8; 16384];
            let n = s.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
            let email = target
                .split_once("email=")
                .map(|(_, v)| {
                    String::from_utf8_lossy(&pct_decode(v.split('&').next().unwrap_or("")))
                        .into_owned()
                })
                .unwrap_or_default();
            // The vulnerable mailer: header lines come from user input, and
            // its relay is the local SMTP listener.
            for line in email.split("\r\n") {
                let Some(rcpt) = line.strip_prefix("BCC:") else {
                    continue;
                };
                let Ok(mut m) = std::net::TcpStream::connect(("127.0.0.1", smtp_port)) else {
                    continue;
                };
                let _ = m.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let mut b = [0u8; 512];
                let _ = m.read(&mut b);
                for cmd in [
                    "EHLO shop.test\r\n".to_string(),
                    "MAIL FROM:<shop@shop.test>\r\n".into(),
                    format!("RCPT TO:<{rcpt}>\r\n"),
                    "DATA\r\n".into(),
                    "Subject: hi\r\n\r\nthanks\r\n.\r\n".into(),
                    "QUIT\r\n".into(),
                ] {
                    let _ = m.write_all(cmd.as_bytes());
                    let _ = m.read(&mut b);
                }
            }
            let body = "<html>thanks</html>";
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    let shared = net::Shared::in_memory();
    shared.oob.set_supplier(true);
    shared.oob.set_mail(true);
    shared.oob.stock((0..80).map(|_| {
        let p = collab.generate_payload();
        (p.token, p.dns_name)
    }));
    let path = "/contact?email=a@b.c";
    let mut e = entry(path, false, "");
    e.host = "127.0.0.1".into();
    e.port = port;
    e.req_raw = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
        .into_bytes()
        .into();
    audit_requests(&shared, vec![e]);
    let mut raised = Vec::new();
    let t0 = std::time::Instant::now();
    while t0.elapsed() < std::time::Duration::from_secs(10) {
        raised.extend(shared.oob.match_new(&collab));
        if raised.iter().any(|i| i.name == "SMTP header injection") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let kinds: Vec<_> = collab
        .interactions()
        .iter()
        .map(|i| (i.kind().label(), i.token.clone()))
        .collect();
    collab.stop_all();
    let issue = raised
        .iter()
        .find(|i| i.name == "SMTP header injection")
        .unwrap_or_else(|| {
            panic!(
                "no SMTP header injection; raised {:?}; interactions {kinds:?}",
                raised.iter().map(|i| &i.name).collect::<Vec<_>>()
            )
        });
    assert!(issue.detail.contains("email"), "{}", issue.detail);
    // Without mail, a plain audit plans no SMTP pairs.
    shared.oob.set_mail(false);
    assert!(pooled_smtp(&shared, format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes()).is_empty());
}

/// RV-3 (#1299) from a real send: a newsletter form mails whatever
/// address it is given, through the local Collaborator's SMTP listener,
/// and the audit reports Burp's "External service interaction (SMTP)" on
/// that parameter. Its twin, which never sends mail, reports nothing of
/// the kind.
#[test]
fn a_real_mail_to_a_scan_payload_is_an_smtp_interaction() {
    crate::test_checks();
    use std::io::{Read, Write};
    let run = |sends_mail: bool| {
        let mut collab = webprobe_collab::collaborator::CollaboratorState::new();
        let smtp_port = collab.start_smtp_on(0).expect("SMTP listener");
        let stocked: Vec<(String, String)> = (0..80)
            .map(|_| {
                let p = collab.generate_payload();
                (p.token, p.dns_name)
            })
            .collect();
        let hosts: Vec<String> = stocked.iter().map(|(_, h)| h.clone()).collect();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut buf = vec![0u8; 16384];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let to = target
                    .split_once("to=")
                    .map(|(_, v)| {
                        String::from_utf8_lossy(&pct_decode(v.split('&').next().unwrap_or("")))
                            .into_owned()
                    })
                    .unwrap_or_default();
                // The mailer delivers to the domain in the address (its MX
                // is the local listener): any stocked payload host.
                let host = hosts.iter().find(|h| to.contains(h.as_str()));
                if let (true, Some(host)) = (sends_mail, host)
                    && let Ok(mut m) = std::net::TcpStream::connect(("127.0.0.1", smtp_port))
                {
                    let _ = m.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let mut b = [0u8; 512];
                    let _ = m.read(&mut b);
                    for cmd in [
                        "EHLO shop.test\r\n".to_string(),
                        "MAIL FROM:<news@shop.test>\r\n".into(),
                        format!("RCPT TO:<subscriber@{host}>\r\n"),
                        "DATA\r\n".into(),
                        "Subject: welcome\r\n\r\nthanks\r\n.\r\n".into(),
                        "QUIT\r\n".into(),
                    ] {
                        let _ = m.write_all(cmd.as_bytes());
                        let _ = m.read(&mut b);
                    }
                }
                let body = "<html>subscribed</html>";
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        let shared = net::Shared::in_memory();
        shared.oob.set_supplier(true);
        shared.oob.set_mail(true);
        shared.oob.stock(stocked);
        let path = "/subscribe?to=me@example.com";
        let mut e = entry(path, false, "");
        e.host = "127.0.0.1".into();
        e.port = port;
        e.req_raw = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .into_bytes()
            .into();
        audit_requests(&shared, vec![e]);
        let mut raised = Vec::new();
        let t0 = std::time::Instant::now();
        let wait = std::time::Duration::from_secs(if sends_mail { 10 } else { 2 });
        while t0.elapsed() < wait {
            raised.extend(shared.oob.match_new(&collab));
            if raised
                .iter()
                .any(|i| i.name == "External service interaction (SMTP)")
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let mails = collab
            .interactions()
            .iter()
            .filter(|i| i.kind().label() == "SMTP")
            .count();
        collab.stop_all();
        (raised, mails)
    };
    let (raised, mails) = run(true);
    assert!(mails > 0, "the lab delivered no mail");
    let issue = raised
        .iter()
        .find(|i| i.name == "External service interaction (SMTP)")
        .unwrap_or_else(|| {
            panic!(
                "no SMTP interaction issue; raised {:?}",
                raised.iter().map(|i| &i.name).collect::<Vec<_>>()
            )
        });
    assert_eq!(issue.path, "/subscribe");
    assert_eq!(
        (issue.sev.as_str(), issue.confidence.as_str()),
        ("high", "Certain")
    );
    assert!(
        issue
            .detail
            .contains("was submitted in the <b>to</b> parameter"),
        "{}",
        issue.detail
    );
    let (raised, mails) = run(false);
    assert_eq!(mails, 0);
    assert!(
        !raised
            .iter()
            .any(|i| i.name.starts_with("External service interaction (SMTP)")),
        "{:?}",
        raised.iter().map(|i| &i.name).collect::<Vec<_>>()
    );
}

/// #1303 (F-09): a scan run with the library's passive-only configuration
/// (the issue selection of Burp's "Audit checks - passive") runs no active
/// check: it sends at most one request per item (the base response, which
/// these items do not carry), where a default scan of them sends hundreds,
/// and reports no issue type the selection excludes.
#[test]
fn a_passive_only_library_config_runs_no_active_checks() {
    crate::test_checks();
    let items = |port| {
        vec![
            guestbook_entry(port, "POST", "/comment", "c=hi"),
            guestbook_entry(port, "GET", "/list", ""),
        ]
    };
    let (port, hits) = guestbook(false);
    let full = Shared::in_memory();
    run_task(&full, items(port));
    let default_hits = hits.swap(0, Ordering::SeqCst);

    let shared = Shared::in_memory();
    let passive = crate::scan_library::parse_config(
        "Audit checks - passive",
        r#"{"scanner":{"issues_reported":{"scan_type_intrusive_active":false,"scan_type_light_active":false,"scan_type_medium_active":false,"scan_type_passive":true,"scan_type_javascript_analysis":false,"select_individual_issues":false,"selected_issues":[]}}}"#
            .as_bytes(),
        false,
    )
    .expect("a valid configuration");
    {
        let slot = crate::scan_config::shared_config(&shared);
        let mut live = slot.lock();
        let applied = crate::scan_library::apply(&[&passive], &live, 1, 1);
        *live = applied.config;
    }
    run_task(&shared, items(port));
    let passive_hits = hits.load(Ordering::SeqCst);
    assert!(default_hits > 50, "default scan requests: {default_hits}");
    assert!(
        passive_hits <= 2,
        "passive-only sent {passive_hits} requests, the default scan {default_hits}"
    );
    let filter = crate::scan_config::shared_config(&shared)
        .lock()
        .issues
        .clone()
        .expect("the passive-only selection is installed");
    for issue in shared.issues.lock().iter() {
        assert!(
            webprobe_support::scan_filter::filter_allows(&filter, &issue.name, false),
            "an issue the passive-only selection excludes: {}",
            issue.name
        );
    }
}

/// `scanner.error_handling`: a target that answers only the base request
/// and drops every probe. Two failed checks in a row skip a point, two
/// skipped points fail the item and the rest of its points are not
/// audited, so far fewer probes are sent than with the limits off.
#[test]
fn a_target_that_stops_answering_fails_the_audit_item() {
    crate::test_checks();
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicU64, Ordering};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = std::sync::Arc::new(AtomicU64::new(0));
    let counter = hits.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            counter.fetch_add(1, Ordering::SeqCst);
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = vec![0u8; 16384];
            let n = s.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let target = head.split_whitespace().nth(1).unwrap_or("/");
            // The base request only; anything else is dropped unanswered.
            if head.starts_with("GET ") && target == "/page?a=1&b=2&c=3&d=4&e=5" {
                let body = "<html><body>ok</body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        }
    });
    let run = |limits: crate::scan_config::AuditErrorHandling| {
        let shared = net::Shared::in_memory();
        shared.scan_cfg.concurrency.store(1, Ordering::SeqCst);
        crate::scan_config::shared_config(&shared)
            .lock()
            .audit_errors = limits;
        let req =
            format!("GET /page?a=1&b=2&c=3&d=4&e=5 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let entry = HistEntry {
            mime_memo: Default::default(),
            item_uuid: None,
            id: 1,
            ts: 0,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            https: false,
            path: "/page?a=1&b=2&c=3&d=4&e=5".into(),
            status: "200".into(),
            resp_len: 0,
            req_raw: req.into_bytes().into(),
            resp_raw: None,
            note: None,
            highlight: None,
            audited: false,
            params: true,
            edited: false,
            orig_req: None,
            orig_resp: None,
            extension: String::new(),
            title: String::new(),
            cookies: String::new(),
            listener_port: 0,
            ip: String::new(),
            diffs: None,
            source: Default::default(),
            timing: None,
        };
        hits.store(0, Ordering::SeqCst);
        start_active_scan(shared.clone(), entry, &[], &[]);
        let t0 = std::time::Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(200));
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(240) {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(!shared.scan.is_busy(), "scan did not finish");
        let skipped = shared
            .events
            .lock()
            .iter()
            .filter(|l| l.contains("scan.point_skipped"))
            .count();
        (
            shared.scan.run().item_failed.load(Ordering::SeqCst),
            skipped,
            hits.load(Ordering::SeqCst),
        )
    };
    let (failed, skipped, with_limits) = run(Default::default());
    assert!(
        failed,
        "the item failed (skipped {skipped}, probes {with_limits})"
    );
    assert_eq!(skipped, 2, "two points skipped, then the item failed");
    let off = crate::scan_config::AuditErrorHandling {
        skip_point_after: 0,
        fail_item_after: 0,
        ..Default::default()
    };
    let (failed, skipped, without) = run(off);
    assert!(!failed && skipped == 0, "limits off: nothing skipped");
    assert!(
        with_limits * 2 < without,
        "probes with the limits {with_limits}, without {without}"
    );
}

/// `scanner.frequently_occurring_insertion_points`: the same cookie on
/// every item, ignored by the server, gets its full audit only until it is
/// frequent, then the lightweight one. A cookie the server reflects keeps
/// getting its full audit, and with the setting off nothing is shortened.
#[test]
fn a_frequent_cookie_the_server_ignores_gets_the_lightweight_audit() {
    crate::test_checks();
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicU64, Ordering};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = std::sync::Arc::new(AtomicU64::new(0));
    let counter = hits.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            counter.fetch_add(1, Ordering::SeqCst);
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = vec![0u8; 16384];
            let n = s.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            // `echo` is reflected; `sid` and everything else are ignored.
            let echo = head
                .lines()
                .find_map(|l| l.strip_prefix("Cookie: "))
                .and_then(|c| c.split("; ").find_map(|kv| kv.strip_prefix("echo=")))
                .unwrap_or("")
                .replace(['<', '>', '"', '\''], "");
            let body = format!("<html><body>page {echo}</body></html>");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let run = |cookie: &str, on: bool| {
        let shared = net::Shared::in_memory();
        shared.scan_cfg.concurrency.store(1, Ordering::SeqCst);
        // Only cookies, so the repeated headers do not count here.
        crate::scan_config::shared_config(&shared)
            .lock()
            .frequent_points = crate::scan_config::FrequentPoints {
            url_params: false,
            body_params: false,
            cookies: on,
            param_name: false,
            http_headers: false,
            entire_body: false,
            url_path_filename: false,
            url_path_folders: false,
        };
        hits.store(0, Ordering::SeqCst);
        for i in 0..6 {
            let path = format!("/p{i}");
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\n\r\n"
            );
            let entry = HistEntry {
                id: i + 1,
                method: "GET".into(),
                host: "127.0.0.1".into(),
                port,
                path,
                status: "200".into(),
                req_raw: req.into_bytes().into(),
                params: true,
                ..Default::default()
            };
            start_active_scan(shared.clone(), entry, &[], &[]);
            let t0 = std::time::Instant::now();
            std::thread::sleep(std::time::Duration::from_millis(100));
            while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(120) {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            assert!(!shared.scan.is_busy(), "scan did not finish");
        }
        let quick = shared
            .events
            .lock()
            .iter()
            .filter(|l| l.contains("scan.frequent_point"))
            .count();
        // RV-21: the points named by the reflection issues.
        let points: Vec<String> = shared
            .issues
            .lock()
            .iter()
            .filter(|i| i.name == "Input returned in response (reflected)")
            .map(|i| i.insertion_point.clone())
            .collect();
        (quick, hits.load(Ordering::SeqCst), points)
    };
    let (quick, with, _) = run("sid=abc123", true);
    // Items 1 to 3 audit it in full; 4 to 6 lightly.
    assert_eq!(quick, 3, "lightweight audits");
    let (quick, without, _) = run("sid=abc123", false);
    assert_eq!(quick, 0);
    assert!(with < without, "requests with {with}, without {without}");
    let (quick, _, points) = run("echo=abc123", true);
    assert_eq!(quick, 0, "a reflected cookie is always audited in full");
    // Each item's reflection issue names the cookie it came from (RV-21),
    // which is what marks the point as raised.
    assert_eq!(points.len(), 6, "one reflection issue per item: {points:?}");
    assert!(
        points.iter().all(|p| p == "echo cookie"),
        "points: {points:?}"
    );
}

/// RV-26: a repeated cookie that raises an issue on every item is never
/// treated as frequent. The server evaluates template expressions in the
/// `tpl` cookie and otherwise ignores it, so the lightweight audit's probe
/// alone shows no processing: had the raised items counted as clean, items
/// 4 to 6 would get only the lightweight audit and no issue.
#[test]
fn a_frequent_cookie_that_raises_an_issue_keeps_its_full_audit() {
    crate::test_checks();
    use std::io::{Read, Write};
    use std::sync::atomic::Ordering;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let re = regex::Regex::new(r"[{%#\[$]{1,2}(\d+)\*'?(\d+)'?[}%#\]]{1,2}").unwrap();
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = vec![0u8; 16384];
            let n = s.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let tpl = head
                .lines()
                .find_map(|l| l.strip_prefix("Cookie: "))
                .and_then(|c| c.split("; ").find_map(|kv| kv.strip_prefix("tpl=")))
                .unwrap_or("")
                .to_string();
            let tpl = util::url_decode(&tpl);
            // Only a template expression changes the page.
            let body = if re.is_match(&tpl) {
                let mut out = tpl.clone();
                for c in re.captures_iter(&tpl) {
                    let (x, y): (i64, i64) = (c[1].parse().unwrap(), c[2].parse().unwrap());
                    out = out.replace(&c[0], &(x * y).to_string());
                }
                format!("<html><body>hello {out}</body></html>")
            } else {
                "<html><body>hello</body></html>".to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let shared = net::Shared::in_memory();
    shared.scan_cfg.concurrency.store(1, Ordering::SeqCst);
    {
        let cfg_slot = crate::scan_config::shared_config(&shared);
        let mut cfg = cfg_slot.lock();
        for (id, ..) in crate::scan::check_catalogue() {
            if id != "active.server-side-template-injection" {
                cfg.disabled_checks.insert(id.into());
            }
        }
        cfg.frequent_points = crate::scan_config::FrequentPoints {
            url_params: false,
            body_params: false,
            cookies: true,
            param_name: false,
            http_headers: false,
            entire_body: false,
            url_path_filename: false,
            url_path_folders: false,
        };
    }
    for i in 0..6 {
        let path = format!("/p{i}");
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: tpl=abc123\r\n\r\n");
        let entry = HistEntry {
            id: i + 1,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path,
            status: "200".into(),
            req_raw: req.into_bytes().into(),
            params: true,
            ..Default::default()
        };
        start_active_scan(shared.clone(), entry, &[], &[]);
        let t0 = std::time::Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(100));
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(120) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(!shared.scan.is_busy(), "scan did not finish");
    }
    let quick = shared
        .events
        .lock()
        .iter()
        .filter(|l| l.contains("scan.frequent_point"))
        .count();
    let points: Vec<(String, String)> = shared
        .issues
        .lock()
        .iter()
        .filter(|i| i.name == "Server-side template injection")
        .map(|i| (i.path.clone(), i.insertion_point.clone()))
        .collect();
    assert_eq!(quick, 0, "lightweight audits; issues {points:?}");
    assert_eq!(points.len(), 6, "one issue per item: {points:?}");
    assert!(points.iter().all(|(_, p)| p == "tpl cookie"), "{points:?}");
}

/// RV-21: a check that builds its issue with plain `mk` (SQL error
/// injection) raises on a repeated cookie in every item, and the cookie
/// keeps its full audit. The issue is stamped with the point that raised
/// it; without that, items 1 to 3 would count as clean and items 4 to 6
/// would get only the lightweight audit.
#[test]
fn a_frequent_cookie_raising_an_mk_built_issue_keeps_its_full_audit() {
    crate::test_checks();
    use std::io::{Read, Write};
    use std::sync::atomic::Ordering;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = vec![0u8; 16384];
            let n = s.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let q = head
                .lines()
                .find_map(|l| l.strip_prefix("Cookie: "))
                .and_then(|c| c.split("; ").find_map(|kv| kv.strip_prefix("q=")))
                .map(util::url_decode)
                .unwrap_or_default();
            // An unbalanced single quote breaks the query; a double quote
            // is rejected first, so the lightweight audit's `'"<` probe sees
            // the normal page and only the SQL check's own payload errors.
            let body = if q.matches('\'').count() % 2 == 1 && !q.contains('"') {
                "<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version</body></html>"
            } else {
                "<html><body>results</body></html>"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let shared = net::Shared::in_memory();
    shared.scan_cfg.concurrency.store(1, Ordering::SeqCst);
    {
        let cfg_slot = crate::scan_config::shared_config(&shared);
        let mut cfg = cfg_slot.lock();
        for (id, ..) in crate::scan::check_catalogue() {
            if id != "active.sql-injection-error" {
                cfg.disabled_checks.insert(id.into());
            }
        }
        cfg.frequent_points = crate::scan_config::FrequentPoints {
            url_params: false,
            body_params: false,
            cookies: true,
            param_name: false,
            http_headers: false,
            entire_body: false,
            url_path_filename: false,
            url_path_folders: false,
        };
    }
    for i in 0..6 {
        let path = format!("/p{i}");
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: q=abc123\r\n\r\n");
        let entry = HistEntry {
            id: i + 1,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path,
            status: "200".into(),
            req_raw: req.into_bytes().into(),
            params: true,
            ..Default::default()
        };
        start_active_scan(shared.clone(), entry, &[], &[]);
        let t0 = std::time::Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(100));
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(120) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(!shared.scan.is_busy(), "scan did not finish");
    }
    let quick = shared
        .events
        .lock()
        .iter()
        .filter(|l| l.contains("scan.frequent_point"))
        .count();
    let points: Vec<(String, String)> = shared
        .issues
        .lock()
        .iter()
        .filter(|i| i.name == "SQL injection")
        .map(|i| (i.path.clone(), i.insertion_point.clone()))
        .collect();
    assert_eq!(quick, 0, "lightweight audits; issues {points:?}");
    assert_eq!(points.len(), 6, "one issue per item: {points:?}");
    assert!(points.iter().all(|(_, p)| p == "q cookie"), "{points:?}");
}

/// JWT attacks: a forged token is accepted only when it gets the original
/// token's response. `/safe` rejects a forged "none" or "jwk" token with an
/// "unsupported algorithm" 401 that differs from the control's "signature
/// mismatch" 401; that difference alone once raised both issues.
#[test]
fn a_jwt_rejected_with_a_different_message_is_not_accepted() {
    crate::test_checks();
    use std::io::{Read, Write};
    use std::sync::atomic::Ordering;
    const HS256: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
    const ALICE: &str = "eyJzdWIiOiJhbGljZSJ9";
    const SIG: &str = "c2lnbmF0dXJlLWJ5dGVzLWhlcmU";
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = vec![0u8; 16384];
            let n = s.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = head.split(' ').nth(1).unwrap_or("").to_string();
            let token = head
                .lines()
                .find_map(|l| l.strip_prefix("Authorization: Bearer "))
                .unwrap_or("")
                .trim()
                .to_string();
            let parts: Vec<&str> = token.split('.').collect();
            let (status, body) = if parts.len() != 3 {
                ("401 Unauthorized", "no bearer token")
            } else if path == "/vuln" {
                // Never checks the header or the signature.
                if parts[1] == ALICE {
                    ("200 OK", "Welcome, alice")
                } else {
                    ("401 Unauthorized", "signature mismatch")
                }
            } else if parts[0] != HS256 {
                ("401 Unauthorized", "unsupported algorithm")
            } else if parts[1] == ALICE && parts[2] == SIG {
                ("200 OK", "Welcome, alice")
            } else {
                ("401 Unauthorized", "signature mismatch")
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let shared = net::Shared::in_memory();
    shared.scan_cfg.concurrency.store(1, Ordering::SeqCst);
    {
        let cfg_slot = crate::scan_config::shared_config(&shared);
        let mut cfg = cfg_slot.lock();
        for (id, ..) in crate::scan::check_catalogue() {
            if !id.starts_with("active.jwt") {
                cfg.disabled_checks.insert(id.into());
            }
        }
    }
    for (i, path) in ["/vuln", "/safe"].into_iter().enumerate() {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {HS256}.{ALICE}.{SIG}\r\n\r\n"
        );
        let entry = HistEntry {
            id: i as u64 + 1,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: path.into(),
            status: "200".into(),
            req_raw: req.into_bytes().into(),
            ..Default::default()
        };
        start_active_scan(shared.clone(), entry, &[], &[]);
        let t0 = std::time::Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(100));
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(120) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(!shared.scan.is_busy(), "scan did not finish");
    }
    let found: Vec<(String, String)> = shared
        .issues
        .lock()
        .iter()
        .filter(|i| i.name.starts_with("JWT"))
        .map(|i| (i.path.clone(), i.name.clone()))
        .collect();
    assert!(
        found.iter().all(|(p, _)| p == "/vuln"),
        "issues on the safe endpoint: {found:?}"
    );
    for name in ["JWT signature not verified", "JWT none algorithm supported"] {
        assert!(
            found.iter().any(|(p, n)| p == "/vuln" && n == name),
            "{name} missing: {found:?}"
        );
    }
}

/// scanner.audit_optimization.skip_ineffective_checks: file path traversal
/// is not tried on a base value holding a character no file name holds,
/// and is when the setting is off.
#[test]
fn traversal_is_skipped_on_a_value_unlike_a_file_name() {
    crate::test_checks();
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = vec![0u8; 16384];
            let n = s.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
            let file = target
                .split_once("file=")
                .map(|(_, v)| pct_decode(v.split('&').next().unwrap_or("")))
                .unwrap_or_default();
            let file = file.split(|b| *b == 0).next().unwrap_or(&[]).to_vec();
            let f = String::from_utf8_lossy(&file);
            let body = if f.ends_with("/etc/passwd") {
                "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\n".to_string()
            } else {
                "<html><body>no such page</body></html>".to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let found = |skip: bool| {
        let shared = net::Shared::in_memory();
        crate::scan_config::shared_config(&shared)
            .lock()
            .audit_optimization
            .skip_ineffective_checks = skip;
        let path = "/read?file=a%7Cb.txt";
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let entry = HistEntry {
            id: 1,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: path.into(),
            status: "200".into(),
            req_raw: req.into_bytes().into(),
            params: true,
            extension: "txt".into(),
            ..Default::default()
        };
        start_active_scan(shared.clone(), entry, &[], &[]);
        let t0 = std::time::Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(100));
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(90) {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(!shared.scan.is_busy(), "scan did not finish");
        shared
            .issues
            .lock()
            .iter()
            .any(|i| i.name == "File path traversal")
    };
    assert!(!found(true), "skipped by default");
    assert!(found(false), "tried with the setting off");
}

/// scanner.modifying_parameter_locations: an application that reads a
/// parameter only from a form body is found through the URL parameter
/// moved there, and is not when the move is off.
#[test]
fn a_url_parameter_moved_to_the_body_is_audited_there() {
    crate::test_checks();
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = vec![0u8; 16384];
            let n = s.read(&mut buf).unwrap_or(0);
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            // Only a POST form body's `file` is read; the query is ignored.
            let body_part = text.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("");
            let file = if text.starts_with("POST ") {
                body_part
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("file="))
                    .map(|v| pct_decode(&v.replace('+', " ")))
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let file = file.split(|b| *b == 0).next().unwrap_or(&[]).to_vec();
            let f = String::from_utf8_lossy(&file);
            let body = if f.ends_with("/etc/passwd") {
                "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\n".to_string()
            } else {
                "<html><body>no such page</body></html>".to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let found = |moves: bool| {
        let shared = net::Shared::in_memory();
        crate::scan_config::shared_config(&shared)
            .lock()
            .param_moves
            .url_to_body = moves;
        let path = "/read?file=a.txt";
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let entry = HistEntry {
            id: 1,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: path.into(),
            status: "200".into(),
            req_raw: req.into_bytes().into(),
            params: true,
            extension: "txt".into(),
            ..Default::default()
        };
        start_active_scan(shared.clone(), entry, &[], &[]);
        let t0 = std::time::Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(100));
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(180) {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(!shared.scan.is_busy(), "scan did not finish");
        shared
            .issues
            .lock()
            .iter()
            .any(|i| i.name == "File path traversal")
    };
    assert!(!found(false), "the query alone is never read");
    assert!(found(true), "found through the moved parameter");
}

/// Burp's "Audit checks - critical issues only" selects Perl, Ruby and
/// Python code injection. The time-based code injection check reports
/// them, so they have a check, and a selection of only one of them still
/// runs it.
#[test]
fn code_injection_languages_have_the_time_based_check() {
    crate::test_checks();
    for name in [
        "Perl code injection",
        "Ruby code injection",
        "Python code injection",
        "PHP code injection",
        "Unidentified code injection",
    ] {
        let id = issue_type_id(name) as u32;
        assert!(
            checks_for_issue_type(id).contains(&"active.code-injection-time"),
            "{name}"
        );
    }
    assert_eq!(
        secondary_issues("active.code-injection-time").count(),
        4,
        "PHP, Perl, Ruby, Python"
    );
}

/// RV-19: a page listing stored values, one an earlier probe with a stray
/// quote. In HTML a quote opens a value only after `=`, so the stray quote
/// must not hide the later form's action: the newest probe is still a form
/// action (form action hijacking), not a link (link manipulation).
#[test]
fn a_stray_quote_in_an_earlier_stored_value_keeps_later_form_actions() {
    let probe = "https://qwertyui.example/asdfgh";
    for earlier in [
        "seed\"",
        "seed'",
        "a\" b\"c",
        "x\"><y z=\"",
        "seed\"><img src=x onerror=alert(1)>",
        // The stored values ahead of the probe on BurpSy /st/forms when
        // the loaded run reported link manipulation instead.
        "seed\" and false() and \"x\"=\"y",
    ] {
        let page = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<!DOCTYPE html><html><body><h1>Saved</h1><form action=\"{earlier}\" method=\"POST\"><input name=\"answer\"><button>Submit</button></form><form action=\"{probe}\" method=\"POST\"><input name=\"answer\"><button>Submit</button></form></body></html>"
        );
        let contexts = g11_contexts(page.as_bytes(), probe);
        assert!(
            contexts.iter().any(g11_form_action_match),
            "after {earlier:?}: {contexts:?}"
        );
        assert_eq!(
            g11_link_stored_hit(page.as_bytes(), probe),
            None,
            "after {earlier:?}"
        );
    }
}

/// An earlier stored value with an unclosed quoted attribute (`"><x a='`)
/// swallows the markup up to the next matching quote, as a browser's
/// tokenizer does; the probe after it is then not seen as a form action.
/// Pinned so the behaviour is deliberate (sixth review of RV-19).
#[test]
fn an_unclosed_quoted_attribute_in_an_earlier_value_hides_later_forms() {
    let probe = "https://qwertyui.example/asdfgh";
    let page = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body><form action=\"seed\"><x a='\" method=\"POST\"></form><form action='{probe}' method='POST'></form></body></html>"
    );
    let contexts = g11_contexts(page.as_bytes(), probe);
    assert!(!contexts.iter().any(g11_form_action_match), "{contexts:?}");
}

/// The BurpSy shapes of the two cookie extras: every vulnerable row
/// reported, every safe twin not.
#[test]
fn cookie_prefix_and_session_samesite_extras() {
    use crate::scan::passive_checks::{prefix_violations, session_samesite_gap};
    for bad in [
        "__Host-sid=f8; Path=/; HttpOnly; SameSite=Lax",
        "__Host-sid=f8; Secure; Path=/account; HttpOnly",
        "__Host-sid=f8; Secure; HttpOnly; SameSite=Lax",
        "__Host-sid=f8; Secure; Path=/; Domain=takeover.test",
        "__Secure-sid=f8; Path=/; HttpOnly",
        "__HOST-sid=f8; Path=/; HttpOnly",
        "__Host-sid=; Max-Age=0",
    ] {
        assert!(!prefix_violations(bad).is_empty(), "{bad}");
    }
    for ok in [
        "__Host-sid=f8; Secure; Path=/; HttpOnly; SameSite=Lax",
        "__Secure-sid=f8; Secure; Domain=takeover.test; Path=/account",
        "_Host-sid=f8; Path=/app",
        "Host-sid=f8; Domain=takeover.test",
        "__Host-sid=f8; Secure; Path=/; Domain=; HttpOnly",
    ] {
        assert!(prefix_violations(ok).is_empty(), "{ok}");
    }
    for bad in [
        "sessionid=8b1a9953c4611296; Path=/; Secure; HttpOnly",
        "auth_token=8b1a9953c4611296; Path=/; HttpOnly; SameSite=None",
        "pref=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSJ9.Tq3Xh0cpzY7uAp6d7ZbQe4dJjzGv2lWkXcfmHbRj1Ks; Path=/; Secure; HttpOnly; SameSite=Relaxed",
    ] {
        assert!(session_samesite_gap(bad).is_some(), "{bad}");
    }
    for ok in [
        "sessionid=8b1a9953c4611296; Path=/; Secure; HttpOnly; SameSite=Lax",
        "sessionid=8b1a9953c4611296; Path=/; Secure; HttpOnly; SameSite=None",
        "theme=dark; Path=/",
        "consent=yes; Path=/; Max-Age=31536000",
        "csrftoken=0f3c9a1b; Path=/; Secure",
        "sessionid=; Path=/; Max-Age=0",
    ] {
        assert!(session_samesite_gap(ok).is_none(), "{ok}");
    }
}

/// DVWA's 404 page (PHP's built-in server) echoes the requested path with
/// quotes as `&#039;` and spaces left as `%20`: the true and false XPath
/// probes then differ only by their own echo, which is not injection.
#[test]
fn a_mixed_encoding_echo_of_a_boolean_payload_is_stripped() {
    use crate::scan::checks::strip_reflection;
    let page = |echo: &str| {
        let body = format!(
            "<p>The requested resource <code class=\"url\">/index.php{echo}</code> was not found</p>"
        );
        format!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    };
    let t = "index.php' and true() and 'x'='x";
    let f = "index.php' and false() and 'x'='y";
    let echo = |p: &str| {
        p.trim_start_matches("index.php")
            .replace('\'', "&#039;")
            .replace(' ', "%20")
    };
    assert_eq!(
        strip_reflection(&page(&echo(t)), t),
        strip_reflection(&page(&echo(f)), f)
    );
}

/// Two JSON answers that differ only in the order id they echo (and so in
/// their entity tags) are the same once the echo is stripped (Juice Shop's
/// /rest/track-order, 2026-12-19).
#[test]
fn an_echoed_name_does_not_survive_in_the_entity_tag() {
    let page = |id: &str, etag: &str| {
        let body = format!("{{\"status\":\"success\",\"data\":[{{\"orderId\":\"{id}\"}}]}}");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nETag: W/\"{etag}\"\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    };
    let a = "bak_5267-f9cd5882f54c75a3";
    let b = "bak_iqrxreghhb";
    assert_eq!(
        crate::scan::checks::strip_reflection(&page(a, "45-kII4"), a),
        crate::scan::checks::strip_reflection(&page(b, "3a-kZu8"), b)
    );
    // Nothing echoed: the entity tag stays.
    let kept = crate::scan::checks::strip_reflection(&page("other", "1-x"), a);
    assert!(String::from_utf8_lossy(&kept).contains("ETag: W/\"1-x\""));
}

/// The tokenless CSRF verdict (extra): refused without cookies, accepted
/// cross-site, and no SameSite-protected session cookie.
#[test]
fn tokenless_csrf_verdict() {
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let denied = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
    let login = b"HTTP/1.1 302 Found\r\nLocation: /login?next=/fn/csrf/transfer\r\n\r\n";
    let strict = b"HTTP/1.1 200 OK\r\nSet-Cookie: session=x; Path=/; SameSite=Strict\r\nContent-Length: 2\r\n\r\nok";
    let cookies = vec!["session".to_string()];
    let p = "/fn/csrf/transfer";
    assert!(tokenless_csrf_hit(ok, denied, ok, &cookies, p));
    assert!(tokenless_csrf_hit(ok, login, ok, &cookies, p));
    // Accepted without cookies: not the session's action.
    assert!(!tokenless_csrf_hit(ok, ok, ok, &cookies, p));
    // Refused cross-site: Origin or Referer is checked.
    assert!(!tokenless_csrf_hit(ok, denied, denied, &cookies, p));
    // The baseline itself failed.
    assert!(!tokenless_csrf_hit(denied, denied, ok, &cookies, p));
    // The session cookie is reissued SameSite=Strict.
    assert!(!tokenless_csrf_hit(strict, denied, ok, &cookies, p));
    // SameSite on a different cookie does not protect this one.
    assert!(tokenless_csrf_hit(
        strict,
        denied,
        ok,
        &["sid".to_string()],
        p
    ));
    assert_eq!(
        request_cookie_names(&[("Cookie".into(), "a=1; Session=2".into())]),
        vec!["a".to_string(), "session".to_string()]
    );
    assert_eq!(
        samesite_protected(b"HTTP/1.1 200 OK\r\nSet-Cookie: S=1; SameSite=Lax\r\nSet-Cookie: t=2; SameSite=None; Secure\r\n\r\n"),
        vec!["s".to_string()]
    );
}

#[test]
fn registry_lists_every_passive_unit_once() {
    use webprobe_passive_checks::passive_checks::{CH_PASSWORD_GET, CH_PRIVATE_KEY, CH_SSN};
    crate::test_checks();
    let cat = crate::scan::check_catalogue();
    for c in webprobe_passive_checks::passive_checks::PASSIVE_CHECKS {
        assert_eq!(
            cat.iter().filter(|x| x.0 == c.id()).count(),
            1,
            "{}",
            c.id()
        );
    }
    for id in [
        "passive.csp-untrusted-scripts",
        "passive.password-get",
        "passive.private-key-disclosed",
        "passive.ssn-disclosed",
        "passive.vulnerable-js-dependency",
    ] {
        assert!(
            cat.iter()
                .any(|x| x.0 == id && x.2 == "passive, per response"),
            "{id}"
        );
    }
    // The Burp ports report KnowledgeBase names, so they are shown by
    // default.
    for c in [
        csp::CSP_NOT_ENFORCED,
        csp::CSP_UNTRUSTED_SCRIPTS,
        csp::CSP_UNTRUSTED_STYLES,
        csp::CSP_ALLOWLISTED_SCRIPTS,
        csp::CSP_CLICKJACKING,
        csp::CSP_FORM_HIJACKING,
        csp::CSP_MALFORMED,
        CH_PASSWORD_GET,
        CH_PRIVATE_KEY,
        CH_SSN,
        retirejs::CH_VULNERABLE_JS,
        pack::CH_SESSION_TOKEN_URL,
        pack::CH_DUPLICATE_COOKIES,
        pack::CH_CROSS_DOMAIN_SCRIPT,
        pack::CH_COOKIE_PARENT_DOMAIN,
        pack::CH_PASSWORD_URL_QUERY,
        pack::CH_PASSWORD_LATER,
        pack::CH_PASSWORD_COOKIE,
        pack::CH_SOURCE_CODE,
        pack::CH_SERIALIZED,
        pack::CH_DB_CONNECTION,
    ] {
        assert!(crate::scan::is_burp_issue(c.name), "{}", c.name);
    }
}
