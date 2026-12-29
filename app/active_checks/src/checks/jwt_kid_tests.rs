use super::*;
use base64::Engine;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use webprobe_support::sync::Mutex;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;
/// One "second" of the ping schedule in these tests.
const UNIT: Duration = Duration::from_millis(15);

fn token(header: &str) -> String {
    format!(
        "{}.{}.{}",
        B64.encode(header),
        B64.encode(r#"{"sub":"alice"}"#),
        B64.encode([7u8; 32])
    )
}

const WITH_KID: &str = r#"{"alg":"HS256","kid":"key-1"}"#;

fn token_in(raw: &str) -> Option<Jwt> {
    let at = raw.find("tok=")? + 4;
    Jwt::parse(raw[at..].split(['\r', ';']).next()?)
}

/// An application on 127.0.0.1 that is given a token in the cookie `tok`.
/// With `shell` it hands "kid" to a command line: what a shell would do
/// with a ping behind a pipe is played by waiting, no shell is run.
/// Returns the port and the key ids it was sent.
fn app(shell: bool) -> (u16, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = super::super::tests::lab_serve(listener, move |_, _, raw| {
        let kid = token_in(raw)
            .and_then(|t| t.header.get("kid")?.as_str().map(str::to_string))
            .unwrap_or_default();
        log.lock().push(kid.clone());
        if shell
            && let Some((_, rest)) = kid.split_once("|ping -c ")
            && let Some(n) = rest.split(' ').next().and_then(|n| n.parse::<u32>().ok())
        {
            std::thread::sleep(UNIT * n);
        }
        "HTTP/1.1 401 X\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno".into()
    });
    (port, seen)
}

/// Runs the probe on the cookie and returns the scan's state.
fn run(
    port: u16,
    header: &str,
    oob: Vec<(String, String, String)>,
    disabled: &[&str],
) -> Arc<crate::net::Shared> {
    crate::test_checks();
    let shared = crate::net::Shared::in_memory();
    shared.scan_cfg.extra_checks.store(true, Ordering::SeqCst);
    for id in disabled {
        crate::scan_config::shared_config(&shared)
            .lock()
            .disabled_checks
            .insert((*id).to_string());
    }
    let mut cx = super::super::timing_gate_tests::ctx(&shared, port);
    cx.settings.speed = ScanSpeed::Normal;
    cx.req = format!(
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: tok={}\r\n\r\n",
        token(header)
    );
    cx.oob = oob;
    let points = crate::scan::audit_points(&cx.req, &Default::default());
    let idx = points.iter().position(|p| p.name == "tok").unwrap();
    let mut st = ScanState::default();
    let mut pt = PointRun {
        idx,
        ip: &points[idx],
        sqli_reported: Default::default(),
        cmd_reported: Default::default(),
        xpath_reported: Default::default(),
        in_script_or_attribute: Default::default(),
        slow_pattern: false,
    };
    let _tool = crate::net::tool_scope("Scanner");
    probe(&cx, &mut st, &mut pt, &Schedule::OS_PING.with_unit(UNIT));
    shared
}

fn issues(shared: &crate::net::Shared) -> Vec<ScanIssue> {
    shared.issues.lock().clone()
}

#[test]
fn a_kid_that_reaches_a_shell_is_found_by_its_delay() {
    let (port, seen) = app(true);
    let found = issues(&run(port, WITH_KID, Vec::new(), &[]));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "OS command injection");
    assert_eq!(found[0].confidence, "Firm");
    assert!(found[0].detail.contains("kid"), "{}", found[0].detail);
    // The application's own key id stays in front, and what was sent does
    // nothing but wait.
    for kid in seen.lock().iter() {
        assert!(kid.starts_with("key-1"), "{kid}");
        // The original request goes out too, to measure the delay against.
        assert!(kid == "key-1" || kid.contains("ping -"), "{kid}");
        assert!(!kid.contains(['>', '<']), "nothing is written: {kid}");
    }
}

#[test]
fn a_kid_that_reaches_no_shell_is_not_reported() {
    let (port, seen) = app(false);
    assert!(issues(&run(port, WITH_KID, Vec::new(), &[])).is_empty());
    assert!(!seen.lock().is_empty(), "it was tried");
}

#[test]
fn without_a_kid_or_switched_off_nothing_is_sent() {
    let (port, seen) = app(true);
    run(port, r#"{"alg":"HS256"}"#, Vec::new(), &[]);
    let own = "active.jwt.kid-os-command-injection";
    run(port, WITH_KID, Vec::new(), &[own]);
    let both = [
        "active.os-command-injection",
        "active.os-command-injection-time",
    ];
    run(port, WITH_KID, Vec::new(), &both);
    assert_eq!(seen.lock().len(), 0);
}

#[test]
fn a_collaborator_name_is_looked_up_from_the_kid() {
    let (port, seen) = app(false);
    let req = format!(
        "GET / HTTP/1.1\r\nHost: h\r\nCookie: tok={}\r\n\r\n",
        token(WITH_KID)
    );
    crate::test_checks();
    let config = Default::default();
    let slots = slots(req.as_bytes(), &config);
    assert_eq!(slots.len(), 1, "one id for the one token: {slots:?}");
    let oob = vec![(slots[0].clone(), "tokid".into(), "tokid.oast.test".into())];
    let shared = run(port, WITH_KID, oob, &["active.os-command-injection-time"]);
    let sent = seen.lock().clone();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].starts_with("key-1&nslookup -q=cname tokid.oast.test."));
    assert!(issues(&shared).is_empty(), "only a lookup is a proof");

    // No id is asked for where the probe does not run.
    let bare = req.replace(&token(WITH_KID), &token(r#"{"alg":"HS256"}"#));
    assert!(super::slots(bare.as_bytes(), &config).is_empty());
    let mut off = crate::scan_config::ScanConfig::default();
    off.disabled_checks
        .insert("active.jwt.kid-os-command-injection".into());
    assert!(super::slots(req.as_bytes(), &off).is_empty());
}
