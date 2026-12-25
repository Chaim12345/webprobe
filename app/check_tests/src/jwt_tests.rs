// Tests of `jwt_tests` that run real checks, and the helpers they use.

use crate::jwt::{self, Jwt};
use crate::net::{HistEntry, Shared};
use crate::scan::ScanIssue;
use base64::Engine;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

fn b64(bytes: impl AsRef<[u8]>) -> String {
    B64.encode(bytes)
}

/// A compact JWS signed with `ring` (independent of the code under test).
fn sign_hs(alg: &str, key: &[u8], payload: &str) -> String {
    let algo = match alg {
        "HS256" => ring::hmac::HMAC_SHA256,
        "HS384" => ring::hmac::HMAC_SHA384,
        "HS512" => ring::hmac::HMAC_SHA512,
        _ => panic!("alg"),
    };
    let input = format!(
        "{}.{}",
        b64(format!("{{\"alg\":\"{alg}\",\"typ\":\"JWT\"}}")),
        b64(payload)
    );
    let sig = ring::hmac::sign(&ring::hmac::Key::new(algo, key), input.as_bytes());
    format!("{input}.{}", b64(sig.as_ref()))
}

fn entry(req: &str, resp: &str) -> HistEntry {
    HistEntry {
        id: 1,
        method: "GET".into(),
        host: "app.test".into(),
        port: 80,
        path: "/x".into(),
        status: "200".into(),
        req_raw: req.as_bytes().to_vec().into(),
        resp_raw: Some(resp.as_bytes().to_vec().into()),
        ..Default::default()
    }
}

const OK_RESP: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";

fn weak(req: &str, candidates: &[&str], dedupe: bool) -> Vec<ScanIssue> {
    let e = entry(req, OK_RESP);
    let resp = e.resp_raw.clone().unwrap();
    let all = |_: &str| true;
    let cx = webprobe_passive_checks::passive_checks::PassiveCtx::new(&e, &resp, None, &all);
    let mut v = Vec::new();
    webprobe_passive_checks::passive_checks::jwt_weak_secret_with(
        &cx,
        &mut v,
        candidates.iter().copied(),
        dedupe,
    );
    v
}

#[test]
fn passive_weak_secret_reports_a_token_signed_with_a_listed_secret() {
    let t = sign_hs("HS256", b"secret", r#"{"user":"a"}"#);
    let req = format!("GET /x HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer {t}\r\n\r\n");
    let v = weak(&req, &["a", "secret"], false);
    assert_eq!(
        v.len(),
        1,
        "{:?}",
        v.iter().map(|i| &i.name).collect::<Vec<_>>()
    );
    assert_eq!(v[0].name, "JWT weak HMAC secret");
    assert_eq!(v[0].sev, "high");
    assert_eq!(v[0].confidence, "Certain");
    assert!(v[0].detail.contains("<b>secret</b>"), "{}", v[0].detail);
    // Burp reads cookies and parameters too.
    let req = format!("GET /x?t={t} HTTP/1.1\r\nHost: app.test\r\nCookie: s={t}\r\n\r\n");
    assert_eq!(
        weak(&req, &["secret"], false).len(),
        1,
        "the same token in two places is one issue"
    );
}

#[test]
fn passive_weak_secret_negatives() {
    let t = sign_hs("HS256", b"correct horse battery staple", r#"{"user":"a"}"#);
    let req = format!("GET /x HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer {t}\r\n\r\n");
    assert!(
        weak(&req, &["a", "secret", "password"], false).is_empty(),
        "secret not in the list"
    );
    assert!(
        weak(
            "GET /x HTTP/1.1\r\nHost: app.test\r\n\r\n",
            &["secret"],
            false
        )
        .is_empty(),
        "no token"
    );
    // An unsigned token is not an HMAC token.
    let none =
        jwt::none_variants(&Jwt::parse(&sign_hs("HS256", b"secret", "{}")).unwrap()).remove(2);
    let req = format!("GET /x HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer {none}\r\n\r\n");
    assert!(weak(&req, &["secret", ""], false).is_empty());
}

#[test]
fn passive_weak_secret_html_encodes_the_key() {
    let t = sign_hs("HS256", b"<i>&'", r#"{"user":"a"}"#);
    let req = format!("GET /x HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer {t}\r\n\r\n");
    let v = weak(&req, &["<i>&'"], false);
    assert_eq!(v.len(), 1);
    assert!(!v[0].detail.contains("<i>"), "{}", v[0].detail);
    assert!(v[0].detail.contains("&lt;i&gt;&amp;"), "{}", v[0].detail);
}

#[test]
fn passive_weak_secret_dedupe_skips_a_token_already_tried() {
    let t = sign_hs("HS256", b"secret", r#"{"user":"dedupe-test-unique-9f3a"}"#);
    let req = format!("GET /x HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer {t}\r\n\r\n");
    assert_eq!(
        weak(&req, &["secret"], true).len(),
        1,
        "first sighting is checked"
    );
    assert!(
        weak(&req, &["secret"], true).is_empty(),
        "second sighting is skipped"
    );
    assert_eq!(
        weak(&req, &["secret"], false).len(),
        1,
        "without dedupe it is checked again"
    );
}

#[test]
fn passive_checks_are_registered_and_switchable() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    use webprobe_passive_checks::passive_checks::{PASSIVE_CHECKS, run_passive};
    for id in [
        "passive.jwt-weak-hmac-secret",
        "passive.jwt-private-key-disclosed",
    ] {
        assert!(
            PASSIVE_CHECKS.iter().any(|c| c.id() == id),
            "{id} registered"
        );
        assert!(
            crate::scan::check_catalogue().iter().any(|c| c.0 == id),
            "{id} in the scan configuration catalogue"
        );
    }
    // The private-key check needs no secret list, so it exercises the
    // scan-configuration switch end to end. (The weak-secret check reads the
    // user's Burp list through a process-wide OnceLock, which a test cannot
    // set safely.)
    let h = b64(r#"{"alg":"HS256","jwk":{"kty":"RSA","n":"abc","e":"AQAB","d":"privatepart"}}"#);
    let t = format!("{h}.{}.AAAAAAAAAAAAAAAAAAAAAAAAAAAA", b64(r#"{"u":1}"#));
    let req = format!("GET /x HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer {t}\r\n\r\n");
    let echoed = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{t}",
        t.len()
    );
    let e = entry(&req, &echoed);
    let names = |v: Vec<ScanIssue>| -> Vec<String> { v.into_iter().map(|i| i.name).collect() };
    let on = names(run_passive(&e, &|_| true));
    assert!(
        on.iter().any(|n| n == "JWT private key disclosed"),
        "{on:?}"
    );
    let off = names(run_passive(&e, &|id| {
        id != "passive.jwt-private-key-disclosed"
    }));
    assert!(
        !off.iter().any(|n| n == "JWT private key disclosed"),
        "{off:?}"
    );
    // Through the scan configuration the way the live audit does it.
    let shared = Shared::new();
    let live = names(crate::scan::passive_check_for(&shared, &e));
    assert!(
        live.iter().any(|n| n == "JWT private key disclosed"),
        "{live:?}"
    );
    crate::scan_config::shared_config(&shared)
        .lock()
        .disabled_checks
        .insert("passive.jwt-private-key-disclosed".into());
    let live = names(crate::scan::passive_check_for(&shared, &e));
    assert!(
        !live.iter().any(|n| n == "JWT private key disclosed"),
        "{live:?}"
    );
}

#[test]
fn passive_private_key_needs_the_token_echoed_and_a_private_jwk() {
    use webprobe_passive_checks::passive_checks::run_passive;
    let only = |id: &str| id == "passive.jwt-private-key-disclosed";
    let mk = |jwk: &str| {
        let h = b64(format!(r#"{{"alg":"HS256","jwk":{jwk}}}"#));
        format!("{h}.{}.AAAAAAAAAAAAAAAAAAAAAAAAAAAA", b64(r#"{"u":1}"#))
    };
    let run = |t: &str, body: &str| {
        let req = format!("GET /x HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer {t}\r\n\r\n");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        run_passive(&entry(&req, &resp), &only).len()
    };
    let private = mk(r#"{"kty":"RSA","n":"abc","e":"AQAB","d":"x"}"#);
    let public = mk(r#"{"kty":"RSA","n":"abc","e":"AQAB"}"#);
    assert_eq!(run(&private, &format!("echo: {private}")), 1);
    assert_eq!(run(&private, "no token here"), 0, "private key not echoed");
    assert_eq!(
        run(&public, &format!("echo: {public}")),
        0,
        "public key only"
    );
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum App {
    /// Verifies HS256 signatures.
    Proper,
    /// Reads the payload and never looks at the signature.
    IgnoresSignature,
    /// Verifies signatures but also trusts alg "none" with no signature.
    AcceptsNone,
    /// Does not use the token at all.
    Unused,
}

const APP_SECRET: &[u8] = b"a-secret-that-is-in-no-list-0451";

const APP_PAYLOAD: &str = r#"{"sub":"alice","role":"user","iat":1700000000}"#;

fn app_token() -> String {
    sign_hs("HS256", APP_SECRET, APP_PAYLOAD)
}

/// (status, body) for a presented token.
fn verdict(app: App, token: Option<&str>) -> (u16, String) {
    let denied = (401, "invalid token".to_string());
    if app == App::Unused {
        return (200, "welcome page".into());
    }
    let Some(token) = token else { return denied };
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return denied;
    }
    let (Ok(h), Ok(p)) = (B64.decode(parts[0]), B64.decode(parts[1])) else {
        return denied;
    };
    let (Ok(h), Ok(p)) = (
        serde_json::from_slice::<serde_json::Value>(&h),
        serde_json::from_slice::<serde_json::Value>(&p),
    ) else {
        return denied;
    };
    let alg = h["alg"].as_str().unwrap_or("").to_string();
    let verified_hs = || {
        alg == "HS256"
            && B64.decode(parts[2]).is_ok_and(|sig| {
                ring::hmac::verify(
                    &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, APP_SECRET),
                    format!("{}.{}", parts[0], parts[1]).as_bytes(),
                    &sig,
                )
                .is_ok()
            })
    };
    let ok = match app {
        App::Proper => verified_hs(),
        App::IgnoresSignature => true,
        App::AcceptsNone => {
            verified_hs() || (alg.eq_ignore_ascii_case("none") && parts[2].is_empty())
        }
        App::Unused => unreachable!(),
    };
    match (ok, p["sub"].as_str()) {
        (true, Some(sub)) => (200, format!("hello {sub}")),
        _ => denied,
    }
}

/// The token a request carries: cookie `tok`, query `t`, or a Bearer header.
fn presented(head: &str) -> Option<String> {
    let line = head.lines().next().unwrap_or("");
    if let Some(q) = line
        .split(' ')
        .nth(1)
        .and_then(|p| p.split_once('?'))
        .map(|x| x.1)
    {
        for kv in q.split('&') {
            if let Some(v) = kv.strip_prefix("t=") {
                return Some(
                    crate::util::url_decode(v)
                        .trim()
                        .strip_prefix("Bearer ")
                        .map(str::to_string)
                        .unwrap_or_else(|| crate::util::url_decode(v)),
                );
            }
        }
    }
    for l in head.lines() {
        let low = l.to_ascii_lowercase();
        if let Some(c) = low.strip_prefix("cookie:") {
            let _ = c;
            for kv in l[7..].split(';') {
                if let Some(v) = kv.trim().strip_prefix("tok=") {
                    return Some(v.to_string());
                }
            }
        }
        for h in ["authorization:", "x-auth-token:"] {
            if low.starts_with(h) {
                let v = l[h.len()..].trim();
                return Some(v.strip_prefix("Bearer ").unwrap_or(v).to_string());
            }
        }
    }
    None
}

/// A loopback app: one thread per connection, fixed Content-Length bodies,
/// no Date header, nothing random. Returns the port and the heads it saw.
fn responder(app: App) -> (u16, std::sync::Arc<crate::sync::Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(crate::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            let log = log.clone();
            std::thread::spawn(move || {
                s.set_read_timeout(Some(Duration::from_secs(10))).ok();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                log.lock().push(head.clone());
                let (status, body) = verdict(app, presented(&head).as_deref());
                let reason = if status == 200 { "OK" } else { "Unauthorized" };
                let _ = s.write_all(format!("HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
            });
        }
    });
    (port, seen)
}

/// Run an active scan restricted to the JWT check; the issues it raised.
fn scan(
    port: u16,
    request_tail: &str,
    path: &str,
    disabled: &[&str],
    oob: Vec<(String, String, String)>,
) -> (std::sync::Arc<Shared>, Vec<ScanIssue>) {
    let shared = Shared::new();
    {
        let cfg_slot = crate::scan_config::shared_config(&shared);
        let mut cfg = cfg_slot.lock();
        for (id, _, _) in crate::scan::check_catalogue() {
            if id != "active.jwt" {
                cfg.disabled_checks.insert(id.to_string());
            }
        }
        for d in disabled {
            cfg.disabled_checks.insert((*d).to_string());
        }
    }
    let mut e = entry("", "");
    e.host = "127.0.0.1".into();
    e.port = port;
    e.path = path.into();
    e.req_raw = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{request_tail}\r\n")
        .into_bytes()
        .into();
    crate::scan::start_active_scan(shared.clone(), e, &oob, &[]);
    let t0 = Instant::now();
    while shared.scan.is_busy() {
        assert!(
            t0.elapsed() < Duration::from_secs(120),
            "scan did not finish"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let issues = shared.issues.lock().clone();
    (shared, issues)
}

fn jwt_issue_names(issues: &[ScanIssue]) -> Vec<String> {
    let mut n: Vec<String> = issues
        .iter()
        .filter(|i| i.name.starts_with("JWT "))
        .map(|i| i.name.clone())
        .collect();
    n.sort();
    n
}

fn cookie_scan(app: App, disabled: &[&str]) -> Vec<ScanIssue> {
    let (port, _) = responder(app);
    scan(
        port,
        &format!("Cookie: tok={}\r\n", app_token()),
        "/me",
        disabled,
        Vec::new(),
    )
    .1
}

#[test]
fn responder_self_check() {
    // The fixtures behave as described, so the scan tests mean something.
    let t = app_token();
    assert_eq!(verdict(App::Proper, Some(&t)).0, 200);
    assert_eq!(
        verdict(
            App::Proper,
            Some(&jwt::corrupt_signature(&Jwt::parse(&t).unwrap()))
        )
        .0,
        401
    );
    assert_eq!(
        verdict(
            App::Proper,
            Some(&jwt::control_token(&Jwt::parse(&t).unwrap()))
        )
        .0,
        401
    );
    assert_eq!(
        verdict(
            App::IgnoresSignature,
            Some(&jwt::corrupt_signature(&Jwt::parse(&t).unwrap()))
        )
        .0,
        200
    );
    assert_eq!(
        verdict(
            App::IgnoresSignature,
            Some(&jwt::control_token(&Jwt::parse(&t).unwrap()))
        )
        .0,
        401
    );
    assert_eq!(
        verdict(
            App::AcceptsNone,
            Some(&jwt::none_variants(&Jwt::parse(&t).unwrap())[2])
        )
        .0,
        200
    );
    assert_eq!(
        verdict(
            App::Proper,
            Some(&jwt::none_variants(&Jwt::parse(&t).unwrap())[2])
        )
        .0,
        401
    );
}

#[test]
fn active_jwt_app_that_verifies_signatures_reports_nothing() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    let issues = cookie_scan(App::Proper, &[]);
    assert!(
        jwt_issue_names(&issues).is_empty(),
        "{:?}",
        jwt_issue_names(&issues)
    );
}

#[test]
fn active_jwt_app_that_does_not_use_the_token_reports_nothing() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    // The control token cannot be told from the original: no verdict possible.
    let issues = cookie_scan(App::Unused, &[]);
    assert!(
        jwt_issue_names(&issues).is_empty(),
        "{:?}",
        jwt_issue_names(&issues)
    );
}

#[test]
fn active_jwt_signature_not_verified_is_reported_with_burps_name() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    let issues = cookie_scan(App::IgnoresSignature, &[]);
    let names = jwt_issue_names(&issues);
    assert!(
        names.iter().any(|n| n == "JWT signature not verified"),
        "{names:?}"
    );
    let i = issues
        .iter()
        .find(|i| i.name == "JWT signature not verified")
        .unwrap();
    assert_eq!(i.sev, "high");
    assert_eq!(i.confidence, "Tentative");
    assert!(
        i.detail.contains("signature of the JWT within the"),
        "{}",
        i.detail
    );
    assert_eq!(
        i.evidence.len(),
        3,
        "attack, original and control exchanges"
    );
    // An app that never checks the signature also trusts none and a foreign JWK.
    assert!(
        names.iter().any(|n| n == "JWT none algorithm supported"),
        "{names:?}"
    );
    assert!(
        names
            .iter()
            .any(|n| n == "JWT self-signed JWK header supported"),
        "{names:?}"
    );
}

#[test]
fn active_jwt_issue_is_switchable_by_its_id() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    let issues = cookie_scan(
        App::IgnoresSignature,
        &["active.jwt.jwt-signature-not-verified"],
    );
    let names = jwt_issue_names(&issues);
    assert!(
        !names.iter().any(|n| n == "JWT signature not verified"),
        "{names:?}"
    );
    assert!(
        names.iter().any(|n| n == "JWT none algorithm supported"),
        "the other issues stay on: {names:?}"
    );
    let issues = cookie_scan(App::IgnoresSignature, &["active.jwt"]);
    assert!(jwt_issue_names(&issues).is_empty(), "the whole check off");
}

#[test]
fn active_jwt_none_algorithm_is_reported_and_only_that() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    let issues = cookie_scan(App::AcceptsNone, &[]);
    let names = jwt_issue_names(&issues);
    assert!(
        names.iter().any(|n| n == "JWT none algorithm supported"),
        "{names:?}"
    );
    assert!(
        !names.iter().any(|n| n == "JWT signature not verified"),
        "{names:?}"
    );
    assert!(
        !names
            .iter()
            .any(|n| n == "JWT self-signed JWK header supported"),
        "{names:?}"
    );
    let issues = cookie_scan(
        App::AcceptsNone,
        &["active.jwt.jwt-none-algorithm-supported"],
    );
    assert!(jwt_issue_names(&issues).is_empty());
}

#[test]
fn active_jwt_attacks_a_bearer_token_in_a_query_parameter() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    // applies_to / run strip a "Bearer " prefix from the value.
    let (port, seen) = responder(App::IgnoresSignature);
    let t = app_token();
    let (_, issues) = scan(port, "", &format!("/me?t=Bearer%20{t}"), &[], Vec::new());
    let names = jwt_issue_names(&issues);
    assert!(
        names.iter().any(|n| n == "JWT signature not verified"),
        "{names:?}"
    );
    // The attack kept the prefix.
    assert!(
        seen.lock().iter().any(|h| h.contains("t=Bearer%20")
            && h.contains(&format!("{}.", Jwt::parse(&t).unwrap().header_b64))),
        "requests carried 'Bearer <token>'"
    );
}

#[test]
fn active_jwt_attacks_a_bearer_token_in_an_x_header() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    // Header insertion points are the X-* headers, User-Agent and Referer.
    let (port, seen) = responder(App::IgnoresSignature);
    let (_, issues) = scan(
        port,
        &format!("X-Auth-Token: Bearer {}\r\n", app_token()),
        "/me",
        &[],
        Vec::new(),
    );
    let names = jwt_issue_names(&issues);
    assert!(
        names.iter().any(|n| n == "JWT signature not verified"),
        "{names:?}"
    );
    assert!(
        seen.lock()
            .iter()
            .any(|h| h.to_ascii_lowercase().contains("x-auth-token: bearer ")),
        "requests keep the Bearer prefix"
    );
}

#[test]
fn active_jwt_applies_only_to_points_holding_a_token() {
    let t = app_token();
    let cfg = crate::scan_config::ScanConfig::default();
    let check = webprobe_active_checks::checks::JwtAttacks;
    use crate::scan::PointCheck;
    let applies = |req: &str| -> Vec<bool> {
        crate::scan::insertion::audit_points(req, &cfg)
            .iter()
            .map(|ip| check.applies_to(ip))
            .collect()
    };
    let q = applies(&format!(
        "GET /x?a=1&t={t}&b=eyJ HTTP/1.1\r\nHost: h\r\n\r\n"
    ));
    assert_eq!(q.iter().filter(|b| **b).count(), 1, "{q:?}");
    let q = applies(&format!(
        "GET /x?t=Bearer%20{t} HTTP/1.1\r\nHost: h\r\n\r\n"
    ));
    assert_eq!(
        q.iter().filter(|b| **b).count(),
        1,
        "Bearer-prefixed value: {q:?}"
    );
    let q = applies(&format!(
        "GET /x HTTP/1.1\r\nHost: h\r\nCookie: tok={t}\r\n\r\n"
    ));
    assert_eq!(q.iter().filter(|b| **b).count(), 1, "cookie: {q:?}");
    let body = format!("{{\"token\":\"{t}\",\"x\":1}}");
    let q = applies(&format!(
        "POST /x HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    ));
    assert!(q.iter().any(|b| *b), "JSON member: {q:?}");
    let q = applies("GET /x?a=1&b=2 HTTP/1.1\r\nHost: h\r\nCookie: s=abc\r\n\r\n");
    assert!(q.iter().all(|b| !b), "ordinary values: {q:?}");
}

fn jwt_point_index(req: &str, name: &str) -> usize {
    crate::scan::insertion::audit_points(req, &Default::default())
        .iter()
        .position(|ip| ip.name == name)
        .expect("insertion point")
}

#[test]
fn active_jwt_jku_and_x5u_send_a_collaborator_url_and_register_the_id() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    let (port, seen) = responder(App::Proper);
    let req = format!(
        "GET /me HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: tok={}\r\n\r\n",
        app_token()
    );
    let k = jwt_point_index(&req, "tok");
    let oob = vec![
        (
            format!("#{k}:jku"),
            "jkuid".to_string(),
            "jkuid.oast.test".to_string(),
        ),
        (
            format!("#{k}:x5u"),
            "x5uid".to_string(),
            "x5uid.oast.test".to_string(),
        ),
    ];
    let (shared, issues) = scan(
        port,
        &format!("Cookie: tok={}\r\n", app_token()),
        "/me",
        &[],
        oob,
    );
    assert!(
        jwt_issue_names(&issues).is_empty(),
        "nothing reported before an interaction: {:?}",
        jwt_issue_names(&issues)
    );
    let heads = seen.lock().clone();
    let header_of = |name: &str| -> Option<serde_json::Value> {
        heads.iter().find_map(|h| {
            let tok = presented(h)?;
            let j = Jwt::parse(&tok)?;
            j.header.get(name).cloned()
        })
    };
    assert_eq!(
        header_of("jku"),
        Some(serde_json::json!("https://jkuid.oast.test/"))
    );
    assert_eq!(
        header_of("x5u"),
        Some(serde_json::json!("https://x5uid.oast.test/"))
    );
    let pending = shared.oob.pending();
    for (id, name) in [
        ("jkuid", "JWT arbitrary jku header supported"),
        ("x5uid", "JWT arbitrary x5u header supported"),
    ] {
        let p = pending
            .iter()
            .find(|p| p.0 == id)
            .unwrap_or_else(|| panic!("{id} registered"));
        assert_eq!(p.2.name, name);
        assert_eq!(p.2.sev, "high");
        assert_eq!(p.2.confidence, "Certain");
    }
    // The per-issue switch keeps the id from being sent.
    let (port, seen) = responder(App::Proper);
    let oob = vec![(
        format!("#{k}:jku"),
        "jkuid".to_string(),
        "jkuid.oast.test".to_string(),
    )];
    let (shared, _) = scan(
        port,
        &format!("Cookie: tok={}\r\n", app_token()),
        "/me",
        &["active.jwt.jwt-arbitrary-jku-header-supported"],
        oob,
    );
    assert!(shared.oob.pending().is_empty());
    assert!(
        !seen.lock().iter().any(|h| h.contains("oast")),
        "no jku request when switched off"
    );
}

fn http_interaction(token: &str) -> crate::collaborator::Interaction {
    use crate::collaborator::{HttpInteraction, Interaction, InteractionDetail};
    Interaction {
        id: 1,
        at: 0,
        source: "192.0.2.1".into(),
        token: Some(token.into()),
        detail: InteractionDetail::Http(HttpInteraction {
            method: "GET".into(),
            target: "/".into(),
            version: "HTTP/1.1".into(),
            headers: vec![],
            body: vec![],
        }),
    }
}

#[test]
fn active_jwt_jku_interaction_raises_the_jwt_issue() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    let (port, _) = responder(App::Proper);
    let req = format!(
        "GET /me HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: tok={}\r\n\r\n",
        app_token()
    );
    let k = jwt_point_index(&req, "tok");
    let oob = vec![(
        format!("#{k}:jku"),
        "jkuid2".to_string(),
        "jkuid2.oast.test".to_string(),
    )];
    let (shared, _) = scan(
        port,
        &format!("Cookie: tok={}\r\n", app_token()),
        "/me",
        &[],
        oob,
    );
    let got = shared.oob.match_interactions(&[http_interaction("jkuid2")]);
    let names: Vec<&str> = got.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(
        names,
        ["JWT arbitrary jku header supported"],
        "the interaction must raise the JWT issue"
    );
    assert_eq!(got[0].sev, "high");
}

#[test]
fn active_jwt_scan_requests_jku_and_x5u_collaborator_slots() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    let t = app_token();
    let req = format!("GET /me HTTP/1.1\r\nHost: h\r\nCookie: tok={t}\r\n\r\n");
    let k = jwt_point_index(&req, "tok");
    let slots = crate::scan::slots_for(
        req.as_bytes(),
        crate::scan::ScanSpeed::Normal,
        &Default::default(),
    );
    for kind in ["jku", "x5u"] {
        assert!(
            slots.contains(&format!("#{k}:{kind}")),
            "no #{k}:{kind} slot, so a real scan never gets a Collaborator payload for it: {slots:?}"
        );
    }
    // A point that holds no token gets none.
    let req = "GET /me?a=1 HTTP/1.1\r\nHost: h\r\n\r\n";
    let slots = crate::scan::slots_for(
        req.as_bytes(),
        crate::scan::ScanSpeed::Normal,
        &Default::default(),
    );
    assert!(
        !slots
            .iter()
            .any(|s| s.ends_with(":jku") || s.ends_with(":x5u")),
        "{slots:?}"
    );
}
