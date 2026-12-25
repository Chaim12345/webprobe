// #2025: an active scan against an API that wants each request signed.
// The rest of the "sign request" tests are in the engine
// (`net/sign_rule_tests.rs`); this one runs real checks.

use crate::net::{HistEntry, SIGN_ACTION, SessionRule, Shared};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use webprobe_core::signing::{AwsSigV4, Fresh, Signing, Target};

/// What the server made of one request: "200", or why it refused it.
type Log = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

fn header(request: &[u8], name: &str) -> Option<String> {
    crate::util::get_header(&crate::util::parse_http(request).headers, name)
}

/// The time in an `X-Amz-Date` header (20150830T123600Z).
fn amz_date(text: &str) -> Option<time::OffsetDateTime> {
    let n = |from: usize, len: usize| text.get(from..from + len)?.parse::<u16>().ok();
    let month = time::Month::try_from(n(4, 2)? as u8).ok()?;
    let day = time::Date::from_calendar_date(i32::from(n(0, 4)?), month, n(6, 2)? as u8).ok()?;
    let at = time::Time::from_hms(n(9, 2)? as u8, n(11, 2)? as u8, n(13, 2)? as u8).ok()?;
    Some(day.with_time(at).assume_utc())
}

/// A server that holds the AWS credentials of `scheme`: 200 for a request
/// whose signature is right and of the last minutes, 401 otherwise.
fn signed_api(scheme: Signing) -> (u16, Log) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Log::default();
    let seen = log.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                request.extend_from_slice(&buf[..n]);
                let parts = crate::util::parse_http(&request);
                let whole = crate::util::find_head_end(&request).is_some_and(|_| {
                    let length = header(&request, "content-length")
                        .and_then(|l| l.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    request.len() >= parts.head_len + length
                });
                if whole || n == 0 {
                    break;
                }
            }
            if request.is_empty() {
                continue;
            }
            let to = Target {
                host: "127.0.0.1",
                port,
                https: false,
            };
            let given = header(&request, "authorization");
            let stamp = header(&request, "x-amz-date").and_then(|d| amz_date(&d));
            let verdict = match (&given, stamp) {
                (Some(_), Some(now)) => {
                    let fresh = Fresh {
                        now,
                        nonce: String::new(),
                    };
                    let expected = (scheme.sign(&request, to, &fresh).ok())
                        .and_then(|signed| header(&signed, "authorization"));
                    let age = (time::OffsetDateTime::now_utc() - now).whole_seconds();
                    if expected != given {
                        "wrong signature"
                    } else if age.abs() > 300 {
                        "old signature"
                    } else {
                        "200"
                    }
                }
                _ => "no signature",
            };
            seen.lock().unwrap().push((verdict.to_string(), request));
            let (status, body) = match verdict {
                "200" => ("200 OK", "signed ok"),
                why => ("401 Unauthorized", why),
            };
            let _ = stream.write_all(
                format!("HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes(),
            );
        }
    });
    (port, log)
}

/// Every request the checks make, with their payloads in the query and the
/// body, reaches the server signed (AWS Signature Version 4, which signs
/// the body's hash). Without the rule none does.
#[test]
fn an_active_scans_requests_are_signed() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    let scheme = Signing::AwsSigV4(AwsSigV4 {
        access_key: "AKIDTEST".into(),
        secret_key: "aws-value-of-the-test".into(),
        session_token: String::new(),
        region: "eu-west-1".into(),
        service: "execute-api".into(),
    });
    let scan = |with_rule: bool| {
        let (port, log) = signed_api(scheme.clone());
        let shared = Shared::in_memory();
        if with_rule {
            shared.session.rules.lock().push(SessionRule {
                name: "sign".into(),
                action: SIGN_ACTION.into(),
                tools: vec!["Scanner".into()],
                sign: Some(scheme.clone()),
                ..SessionRule::new()
            });
        }
        // Checks that put payloads into the request's parameters, and one
        // that changes its method.
        let mut cfg = crate::scan_config::ScanConfig {
            write_methods: true,
            ..Default::default()
        };
        let keep = ["active.input-returned-reflected", "active.http-put-enabled"];
        let catalogue = crate::scan::check_catalogue();
        for kept in keep {
            assert!(catalogue.iter().any(|c| c.0 == kept), "no check {kept}");
        }
        for (id, ..) in catalogue {
            if !keep.contains(&id) {
                cfg.disabled_checks.insert(id.into());
            }
        }
        *crate::scan_config::shared_config(&shared).lock() = cfg;
        let mut entry = HistEntry {
            method: "POST".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/items?kind=book".into(),
            ..Default::default()
        };
        entry.req_raw = format!(
            "POST /items?kind=book HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 10\r\n\r\nname=alice"
        )
        .into_bytes()
        .into();
        crate::scan::start_active_scan(shared.clone(), entry, &[], &[]);
        let t0 = Instant::now();
        while shared.scan.is_busy() && t0.elapsed() < Duration::from_secs(120) {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(!shared.scan.is_busy(), "the scan did not finish");
        log.lock().unwrap().clone()
    };
    let signed = scan(true);
    assert!(
        signed.len() > 3,
        "the checks sent requests: {}",
        signed.len()
    );
    let refused: Vec<String> = (signed.iter())
        .filter(|(verdict, _)| verdict != "200")
        .map(|(verdict, request)| format!("{verdict}: {}", String::from_utf8_lossy(request)))
        .collect();
    assert!(refused.is_empty(), "{refused:#?}");
    // Requests that differ from the base one went out: the signature is
    // over what the check sent, not over what was captured.
    let changed = (signed.iter())
        .filter(|(_, request)| {
            let text = String::from_utf8_lossy(request);
            !(text.starts_with("POST /items?kind=book ") && text.ends_with("name=alice"))
        })
        .count();
    assert!(changed > 0, "no payload was sent");
    // The control: the same scan without the rule is refused throughout.
    let unsigned = scan(false);
    assert!(!unsigned.is_empty());
    assert!(
        unsigned
            .iter()
            .all(|(verdict, _)| verdict == "no signature")
    );
}
