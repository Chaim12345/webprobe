// #2025: the session rule action "sign request", through the engine.
// Every item in this file is test-only code gated by #[cfg(test)] in mod.rs.
//
// The server of these tests listens on 127.0.0.1, checks the signature of
// each request and refuses one that is wrong, old or repeated.
use super::*;
use crate::signing::{AwsSigV4, EdgeGrid, Fresh, Hawk, OAuth1, Signing, Target};
use std::io::{Read, Write};

/// What the server saw of one request.
#[derive(Clone)]
struct Seen {
    /// 200, or why it was refused.
    verdict: String,
    request: Vec<u8>,
}

type Log = Arc<Mutex<Vec<Seen>>>;

/// One field of an Authorization header: `name="value"` or `name=value`.
fn field(header: &str, name: &str) -> Option<String> {
    let at = header.find(&format!("{name}="))? + name.len() + 1;
    let rest = &header[at..];
    let value = match rest.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next()?,
        None => rest.split([';', ',', ' ']).next()?,
    };
    Some(value.to_string())
}

/// The time and the nonce a signed request says it was signed with.
fn claimed(scheme: &Signing, request: &[u8]) -> Option<Fresh> {
    let parts = util::parse_http(request);
    let auth = util::get_header(&parts.headers, "authorization")?;
    let unix = |text: String| time::OffsetDateTime::from_unix_timestamp(text.parse().ok()?).ok();
    let stamp = |text: &str, date: std::ops::Range<usize>, clock: [usize; 3]| {
        let n = |at: std::ops::Range<usize>| text.get(at)?.parse::<u8>().ok();
        let month = time::Month::try_from(n(date.start + 4..date.start + 6)?).ok()?;
        let day = time::Date::from_calendar_date(
            text.get(date.start..date.start + 4)?.parse().ok()?,
            month,
            n(date.start + 6..date.start + 8)?,
        )
        .ok()?;
        let [h, m, s] = clock;
        let at = time::Time::from_hms(n(h..h + 2)?, n(m..m + 2)?, n(s..s + 2)?).ok()?;
        Some(day.with_time(at).assume_utc())
    };
    Some(match scheme {
        Signing::Hawk(_) => Fresh {
            now: unix(field(&auth, "ts")?)?,
            nonce: field(&auth, "nonce")?,
        },
        Signing::OAuth1(_) => Fresh {
            now: unix(field(&auth, "oauth_timestamp")?)?,
            nonce: field(&auth, "oauth_nonce")?,
        },
        // 20140321T19:34:21+0000
        Signing::EdgeGrid(_) => {
            let text = field(&auth, "timestamp")?;
            Fresh {
                now: stamp(&text, 0..8, [9, 12, 15])?,
                nonce: field(&auth, "nonce")?,
            }
        }
        // 20150830T123600Z, and no nonce: the second is the scheme's limit.
        Signing::AwsSigV4(_) => {
            let text = util::get_header(&parts.headers, "x-amz-date")?;
            Fresh {
                now: stamp(&text, 0..8, [9, 11, 13])?,
                nonce: String::new(),
            }
        }
    })
}

/// A server that holds `scheme`'s credentials: 200 for a request whose
/// signature is right, of the last minutes and not seen before; 401 with
/// the reason otherwise.
fn signed_api(scheme: Signing) -> (u16, Log) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Log::default();
    let seen = log.clone();
    std::thread::spawn(move || {
        let mut nonces = std::collections::HashSet::new();
        for mut stream in listener.incoming().flatten() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            // The head, then as much body as it announces.
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                request.extend_from_slice(&buf[..n]);
                let parts = util::parse_http(&request);
                let whole = util::find_head_end(&request).is_some_and(|_| {
                    let length = util::get_header(&parts.headers, "content-length")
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
            let given = util::get_header(&util::parse_http(&request).headers, "authorization");
            let verdict = match claimed(&scheme, &request) {
                None => "no signature",
                Some(fresh) => {
                    let age = (time::OffsetDateTime::now_utc() - fresh.now).whole_seconds();
                    let expected = (scheme.sign(&request, to, &fresh).ok()).and_then(|r| {
                        util::get_header(&util::parse_http(&r).headers, "authorization")
                    });
                    if expected != given {
                        "wrong signature"
                    } else if age.abs() > 300 {
                        "old signature"
                    } else if !fresh.nonce.is_empty() && !nonces.insert(fresh.nonce) {
                        "repeated signature"
                    } else {
                        "200"
                    }
                }
            };
            seen.lock().push(Seen {
                verdict: verdict.to_string(),
                request,
            });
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

fn body_of(up: &Upstream) -> String {
    let resp = up.resp.clone().unwrap_or_default();
    let head = util::parse_http(&resp).head_len;
    String::from_utf8_lossy(&resp[head.min(resp.len())..]).into_owned()
}

fn sign_rule(name: &str, scheme: &Signing, tools: &[&str]) -> SessionRule {
    SessionRule {
        name: name.into(),
        action: SIGN_ACTION.into(),
        tools: tools.iter().map(|t| t.to_string()).collect(),
        sign: Some(scheme.clone()),
        ..SessionRule::new()
    }
}

fn hawk() -> Signing {
    Signing::Hawk(Hawk {
        id: "tester".into(),
        key: "hawk-key-of-the-test".into(),
        ..Hawk::default()
    })
}

/// Repeater: unsigned without the rule, signed anew at each send, the
/// signature made after the rules listed behind it, and a signed request
/// sent a second time as it is refused by the server.
#[test]
fn repeater_requests_are_signed_afresh_and_last() {
    let scheme = hawk();
    let (port, log) = signed_api(scheme.clone());
    let shared = Shared::in_memory();
    let request = format!(
        "POST /orders?item=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: 9\r\nConnection: close\r\n\r\n{{\"n\": 1}}\n"
    );
    let send = |tool: &'static str| {
        let _tool = tool_scope(tool);
        body_of(&send_raw(&shared, "127.0.0.1", port, request.as_bytes()))
    };
    assert_eq!(send("Repeater"), "no signature");
    {
        let mut rules = shared.session.rules.lock();
        // Listed first, done last: the parameter set by the rule after it
        // is under the signature.
        rules.push(sign_rule("sign", &scheme, &["Repeater"]));
        rules.push(SessionRule {
            action: "set parameter".into(),
            value: "item=2".into(),
            tools: vec!["Repeater".into()],
            ..SessionRule::new()
        });
    }
    shared.session.tracer.set_on(true);
    assert_eq!(send("Repeater"), "signed ok");
    assert_eq!(send("Repeater"), "signed ok", "a new nonce for each send");
    // Not a tool of the rule.
    assert_eq!(send("Scanner"), "no signature");

    let seen = log.lock().clone();
    let signed: Vec<&Seen> = seen.iter().filter(|s| s.verdict == "200").collect();
    assert_eq!(signed.len(), 2);
    for one in &signed {
        let text = String::from_utf8_lossy(&one.request);
        assert!(text.starts_with("POST /orders?item=2 "), "{text}");
        assert_eq!(text.matches("Authorization:").count(), 1, "{text}");
    }
    let nonce = |s: &Seen| claimed(&scheme, &s.request).unwrap().nonce;
    assert_ne!(nonce(signed[0]), nonce(signed[1]));

    // The bytes of a signed request, sent once more by no tool at all.
    let again = send_raw(&shared, "127.0.0.1", port, &signed[0].request);
    assert_eq!(body_of(&again), "repeated signature");
    // And one whose body was changed after it was signed.
    let mut changed = signed[1].request.clone();
    let last = changed.len() - 2;
    changed[last] = b'7';
    assert_eq!(
        body_of(&send_raw(&shared, "127.0.0.1", port, &changed)),
        "wrong signature"
    );

    // The tracer names the scheme and shows the signed request; the key is
    // in neither, nor in the event log.
    let traces = shared.session.tracer.traces();
    let trace = (traces.iter())
        .find(|t| t.tool == "Repeater")
        .expect("a Repeater trace");
    let step = trace.steps.last().unwrap();
    assert_eq!(
        (step.rule.as_str(), step.action.as_str()),
        ("sign", SIGN_ACTION)
    );
    assert!(
        step.notes[0].contains("signed the request with Hawk"),
        "{step:?}"
    );
    let shown = String::from_utf8_lossy(step.request.as_deref().unwrap()).into_owned();
    assert!(
        shown.contains("Authorization: Hawk id=\"tester\""),
        "{shown}"
    );
    let told = format!("{traces:?}\n{}", shared.events.lock().join("\n"));
    assert!(told.contains("signed the request with Hawk"), "{told}");
    assert!(!told.contains("hawk-key-of-the-test"), "{told}");
}

/// An Intruder attack with its payload in a form body: OAuth 1.0a signs
/// the body's parameters, so each request needs its own signature over
/// the payload it carries.
#[test]
fn an_intruder_attack_with_a_body_payload_is_signed_request_by_request() {
    use crate::intruder_run::{AttackSettings, RetryConfig, start};
    use webprobe_intruder::intruder::{self, AttackType, PayloadSource, Template};
    let scheme = Signing::OAuth1(OAuth1 {
        consumer_key: "client".into(),
        consumer_secret: "client-secret-of-the-test".into(),
        token: "token".into(),
        token_secret: "token-secret-of-the-test".into(),
        signature_method: "HMAC-SHA256".into(),
        ..OAuth1::default()
    });
    let (port, log) = signed_api(scheme.clone());
    let shared = Shared::in_memory();
    (shared.session.rules.lock()).push(sign_rule("sign", &scheme, &["Intruder"]));
    let template = format!(
        "POST /search?page=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 12\r\nConnection: close\r\n\r\nq=§x§&sort=a"
    );
    let parsed = Template::parse(&template).unwrap();
    let items: Vec<String> = ["plain", "two words", "a&b=c", "' OR 1=1--", "x"]
        .map(String::from)
        .to_vec();
    let specs = intruder::resolve_specs(
        &parsed,
        AttackType::Sniper,
        &[PayloadSource::SimpleList {
            items: items.clone(),
        }],
    )
    .unwrap();
    let mut settings = AttackSettings::default();
    settings.pool.max_concurrent = 2;
    settings.retry = RetryConfig {
        retries: 0,
        pause_ms: 0,
    };
    let run = start(
        shared.clone(),
        &template,
        AttackType::Sniper,
        specs,
        ("127.0.0.1".into(), port, false),
        settings,
    )
    .unwrap();
    let t0 = std::time::Instant::now();
    while run.is_running() && t0.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!run.is_running(), "the attack did not finish");
    let seen = log.lock().clone();
    // One request for each payload, each accepted.
    let verdicts: Vec<&str> = seen.iter().map(|s| s.verdict.as_str()).collect();
    assert_eq!(verdicts, vec!["200"; items.len()]);
    let bodies: Vec<String> = (seen.iter())
        .map(|s| {
            let head = util::parse_http(&s.request).head_len;
            String::from_utf8_lossy(&s.request[head..]).into_owned()
        })
        .collect();
    // Each payload went out in the body, as Intruder encoded it, and the
    // server found the signature right for that body.
    let distinct: std::collections::HashSet<&String> = bodies.iter().collect();
    assert_eq!(distinct.len(), items.len(), "{bodies:?}");
    assert!(bodies.contains(&"q=plain&sort=a".to_string()), "{bodies:?}");
    assert!(
        bodies
            .iter()
            .all(|b| b.starts_with("q=") && b.ends_with("&sort=a")),
        "{bodies:?}"
    );
    let nonces: std::collections::HashSet<String> = (seen.iter())
        .map(|s| claimed(&scheme, &s.request).unwrap().nonce)
        .collect();
    assert_eq!(nonces.len(), seen.len(), "a nonce for each request");
}

/// An active scan: every request the checks make, with their payloads in
/// the query and the body, reaches the server signed (AWS Signature
/// Version 4, which signs the body's hash). Without the rule none does.
#[test]
fn an_active_scans_requests_are_signed() {
    let scheme = Signing::AwsSigV4(AwsSigV4 {
        access_key: "AKIDTEST".into(),
        secret_key: "aws-secret-of-the-test".into(),
        session_token: String::new(),
        region: "eu-west-1".into(),
        service: "execute-api".into(),
    });
    let scan = |with_rule: bool| {
        let (port, log) = signed_api(scheme.clone());
        let shared = Shared::in_memory();
        if with_rule {
            (shared.session.rules.lock()).push(sign_rule("sign", &scheme, &["Scanner"]));
        }
        // Checks that put payloads into the request's parameters, and one
        // that changes its method.
        let mut cfg = crate::scan_config::ScanConfig::default();
        let keep = ["active.input-returned-reflected", "active.http-put-enabled"];
        for (id, ..) in crate::scan::check_catalogue() {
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
        let t0 = std::time::Instant::now();
        while shared.scan.is_busy() && t0.elapsed() < Duration::from_secs(120) {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(!shared.scan.is_busy(), "the scan did not finish");
        log.lock().clone()
    };
    let signed = scan(true);
    assert!(
        signed.len() > 3,
        "the checks sent requests: {}",
        signed.len()
    );
    let refused: Vec<String> = (signed.iter())
        .filter(|s| s.verdict != "200")
        .map(|s| format!("{}: {}", s.verdict, String::from_utf8_lossy(&s.request)))
        .collect();
    assert!(refused.is_empty(), "{refused:#?}");
    // Requests that differ from the base one went out: the signature is
    // over what the check sent, not over what was captured.
    let changed = (signed.iter())
        .filter(|s| {
            let text = String::from_utf8_lossy(&s.request);
            !(text.starts_with("POST /items?kind=book ") && text.ends_with("name=alice"))
        })
        .count();
    assert!(changed > 0, "no payload was sent");
    // The control: the same scan without the rule is refused throughout.
    let unsigned = scan(false);
    assert!(!unsigned.is_empty());
    assert!(unsigned.iter().all(|s| s.verdict == "no signature"));
}

/// The Proxy signs after match and replace: a rule for the Proxy signs
/// what the replacement left, and the tools' rule is not used for it.
#[test]
fn the_proxy_signs_after_match_and_replace() {
    let scheme = Signing::EdgeGrid(EdgeGrid {
        client_token: "akab-client".into(),
        client_secret: "edge-secret-of-the-test".into(),
        access_token: "akab-access".into(),
        headers_to_sign: vec!["X-Stage".into()],
        ..EdgeGrid::default()
    });
    let shared = Shared::in_memory();
    (shared.session.rules.lock()).push(sign_rule("tools", &hawk(), &["Repeater"]));
    let req = b"POST /papi/v1 HTTP/1.1\r\nHost: 127.0.0.1:8443\r\nX-Stage: staging\r\nContent-Length: 2\r\n\r\n{}";
    // No rule for the Proxy: nothing to do.
    assert_eq!(sign_proxied(&shared, req, 443, true).unwrap(), None);
    (shared.session.rules.lock()).push(sign_rule("edge", &scheme, &["Proxy"]));
    // The session rules themselves leave a proxied request unsigned...
    let after_rules = apply_session_rules(&shared, req, 443, true).unwrap();
    assert_eq!(after_rules, req.to_vec());
    // ...match and replace changes the signed header...
    let replaced = util::replace_or_add_header(&after_rules, "X-Stage", "production");
    // ...and the signature is over that.
    let signed = sign_proxied(&shared, &replaced, 443, true)
        .unwrap()
        .unwrap();
    let fresh = claimed(&scheme, &signed).unwrap();
    let to = Target {
        host: "127.0.0.1",
        port: 8443,
        https: true,
    };
    assert_eq!(signed, scheme.sign(&replaced, to, &fresh).unwrap());
    assert_ne!(
        util::get_header(&util::parse_http(&signed).headers, "authorization"),
        util::get_header(
            &util::parse_http(&scheme.sign(req, to, &fresh).unwrap()).headers,
            "authorization"
        ),
        "the header as it was before the replacement is not what is signed"
    );
    // A proxied request with a body is read whole before the rules run.
    assert!(rules_need_body(
        &shared,
        b"POST /papi/v1 HTTP/1.1\r\nHost: 127.0.0.1:8443\r\n\r\n",
        443,
        true
    ));
}

/// A rule that cannot sign stops the request; it does not go out unsigned.
/// A `{name}` in the settings is filled from the login macro's answer.
#[test]
fn a_rule_that_cannot_sign_stops_the_request_and_a_macro_can_give_the_key() {
    let shared = Shared::in_memory();
    let broken = Signing::OAuth1(OAuth1 {
        consumer_key: "client".into(),
        signature_method: "RSA-SHA256".into(),
        private_key: "not a key".into(),
        ..OAuth1::default()
    });
    (shared.session.rules.lock()).push(sign_rule("broken", &broken, &["Repeater"]));
    let req = b"GET /a HTTP/1.1\r\nHost: h.test\r\n\r\n";
    let apply =
        || apply_session_rules_for(&shared, &SendContext::capture(), "Repeater", req, 80, false);
    let error = apply().unwrap_err();
    assert!(
        error.contains("Session rule 'broken' could not sign the request"),
        "{error}"
    );
    assert!(!error.contains("not a key"), "{error}");

    // The key comes from the last macro's answer.
    let filled = Signing::Hawk(Hawk {
        id: "tester".into(),
        key: "{hawk_key}".into(),
        payload_hash: false,
        ..Hawk::default()
    });
    *shared.session.rules.lock() = vec![sign_rule("filled", &filled, &["Repeater"])];
    let step = crate::macros::parse("GET /login HTTP/1.1\nHost: h.test").remove(0);
    let answer = crate::macros::Answer::of(
        &step,
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"hawk_key\": \"from-the-login\"}".to_vec(),
    );
    (shared.tool_state.get_or_insert::<MacroLastResponse>())
        .lock()
        .clone_from(&answer);
    let signed = apply().unwrap();
    let with_key = Signing::Hawk(Hawk {
        id: "tester".into(),
        key: "from-the-login".into(),
        payload_hash: false,
        ..Hawk::default()
    });
    let to = Target {
        host: "h.test",
        port: 80,
        https: false,
    };
    let fresh = claimed(&with_key, &signed).unwrap();
    assert_eq!(signed, with_key.sign(req, to, &fresh).unwrap());
}

/// A project with a signing rule is saved and opened again with the rule
/// as it was; a rule saved before signing existed opens as it did.
#[test]
fn a_signing_rule_is_saved_with_the_project_and_old_rules_still_open() {
    use crate::project::ProjectSessionRule;
    let rule = sign_rule("sign", &hawk(), &["Scanner", "Repeater"]);
    let dir = std::env::temp_dir().join(format!("webprobe-sign-{}", util::rnd_id(10)));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("signed.webprobe");
    let data = crate::project::ProjectData {
        session_rules: vec![ProjectSessionRule::of(&rule)],
        ..Default::default()
    };
    crate::project::save(&path, &data).unwrap();
    let opened = crate::project::open(&path).unwrap();
    let back: Vec<SessionRule> = (opened.session_rules.iter())
        .map(ProjectSessionRule::to_rule)
        .collect();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(back == vec![rule], "the rule came back changed");

    // A rule as a project from before has it: no `sign` at all.
    let old = serde_json::json!({
        "enabled": true, "name": "auth", "action": "set header",
        "match_text": "", "value": "X-Token: 1", "tools": ["Repeater"],
    });
    let old: ProjectSessionRule = serde_json::from_value(old).unwrap();
    assert!(old.sign.is_none());
    let loaded = old.to_rule();
    assert_eq!(
        (loaded.action.as_str(), loaded.value.as_str()),
        ("set header", "X-Token: 1")
    );
    assert!(loaded.sign.is_none());
    // And written again, it has no new key.
    let written = serde_json::to_value(ProjectSessionRule::of(&loaded)).unwrap();
    assert!(written.get("sign").is_none(), "{written}");
}

/// The settings file's form of the rule (what `--config-file` and the agent
/// tools read): read with its secrets, written without them, and a file
/// without them does not take a rule's secrets away.
#[test]
fn a_settings_file_sets_the_rule_and_an_export_leaves_the_secrets_out() {
    use crate::burp_config::session_rules::{add_session_rules, apply_session_rules};
    let shared = Shared::in_memory();
    let file = |key: &str| {
        serde_json::json!({"project_options": {"sessions": {"session_handling_rules": {"rules": [{
            "description": "sign the API",
            "enabled": true,
            "tools_scope": ["Scanner", "Repeater", "Intruder"],
            "url_scope": "all",
            "actions": [{"type": "sign_request", "enabled": true, "signing": {
                "scheme": "hawk", "id": "tester", "key": key, "payload_hash": true,
            }}],
        }]}}}})
    };
    let mut notes = Vec::new();
    assert_eq!(
        apply_session_rules(&file("hawk-key-of-the-test"), &shared, &mut notes),
        Some(1)
    );
    assert!(notes.is_empty(), "{notes:?}");
    let rules = shared.session.rules.lock().clone();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].action, SIGN_ACTION);
    assert_eq!(rules[0].tools, ["Scanner", "Repeater", "Intruder"]);
    assert!(
        rules[0].sign == Some(hawk()),
        "the scheme was not read as written"
    );

    let mut exported = serde_json::json!({});
    let notes = add_session_rules(&mut exported, &[], &rules);
    let text = exported.to_string();
    assert!(
        text.contains("\"sign_request\"") && text.contains("\"tester\""),
        "{text}"
    );
    assert!(!text.contains("hawk-key-of-the-test"), "{text}");
    assert!(notes.iter().any(|n| n.contains("secrets")), "{notes:?}");

    // The export read back: the rule is replaced and keeps its key.
    let mut notes = Vec::new();
    assert_eq!(apply_session_rules(&exported, &shared, &mut notes), Some(1));
    let rules = shared.session.rules.lock().clone();
    assert_eq!(rules.len(), 1);
    assert!(rules[0].sign == Some(hawk()), "the key was lost");

    // The same export with a wider scope does not get the key: the rule
    // is replaced without it, and a note says so.
    let mut wider = exported.clone();
    wider["sessions"]["session_handling_rules"]["rules"][0]["tools_scope"] =
        serde_json::json!(["Scanner", "Repeater", "Intruder", "Proxy"]);
    let mut notes = Vec::new();
    assert_eq!(apply_session_rules(&wider, &shared, &mut notes), Some(1));
    {
        let rules = shared.session.rules.lock();
        assert_eq!(rules.len(), 1);
        assert!(rules[0].sign.as_ref().is_some_and(|s| s.lacks_secrets()));
    }
    assert!(
        notes.iter().any(|n| n.contains("were not kept")),
        "{notes:?}"
    );
    assert!(!notes.join(" ").contains("hawk-key-of-the-test"));
    // Narrowing keeps it. Put the key back first.
    let mut notes = Vec::new();
    apply_session_rules(&file("hawk-key-of-the-test"), &shared, &mut notes);
    let mut narrower = exported.clone();
    narrower["sessions"]["session_handling_rules"]["rules"][0]["tools_scope"] =
        serde_json::json!(["Repeater"]);
    apply_session_rules(&narrower, &shared, &mut notes);
    assert!(notes.is_empty(), "{notes:?}");
    assert!(
        shared.session.rules.lock()[0].sign == Some(hawk()),
        "the key was lost"
    );

    // Settings that cannot be read leave no half rule, and say so without
    // the values.
    let mut bad = file("k");
    bad["project_options"]["sessions"]["session_handling_rules"]["rules"][0]["actions"][0]["signing"]
        ["scheme"] = serde_json::json!("kerberos");
    bad["project_options"]["sessions"]["session_handling_rules"]["rules"][0]["description"] =
        serde_json::json!("other");
    let mut notes = Vec::new();
    apply_session_rules(&bad, &shared, &mut notes);
    assert_eq!(shared.session.rules.lock().len(), 1);
    assert!(notes.iter().any(|n| n.contains("signing")), "{notes:?}");
}
