// #2098: the session rule action "apply authentication", through the engine.
// Every item in this file is test-only code gated by #[cfg(test)] in mod.rs.
use super::*;
use crate::authn::{ApiKey, Basic, Credential, Fetch, Grant, OAuth2};
use std::io::{Read, Write};

const PASSWORD: &str = "password-of-the-test";

/// An API and its token endpoint on one port. The endpoint gives `t1`, `t2`,
/// ... for the right password; the API answers 200 to the newest token,
/// except under /forbidden, and 401 to anything else.
struct Api {
    port: u16,
    /// Every request but those to the token endpoint.
    seen: Arc<Mutex<Vec<String>>>,
    token_requests: Arc<Mutex<Vec<String>>>,
    /// The number of the token that is good.
    good: Arc<AtomicUsize>,
}

impl Api {
    fn new() -> Api {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let api = Api {
            port: listener.local_addr().unwrap().port(),
            seen: Default::default(),
            token_requests: Default::default(),
            good: Default::default(),
        };
        let (seen, asked, good) = (
            api.seen.clone(),
            api.token_requests.clone(),
            api.good.clone(),
        );
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let request = read_request(&mut stream);
                if request.is_empty() {
                    continue;
                }
                let (status, body) = if request.starts_with("POST /token ") {
                    let right = request.contains(&format!("password={PASSWORD}"));
                    asked.lock().push(request);
                    if right {
                        let n = good.fetch_add(1, Ordering::SeqCst) + 1;
                        let body = format!("{{\"access_token\": \"t{n}\", \"expires_in\": 3600}}");
                        ("200 OK", body)
                    } else {
                        ("400 Bad Request", "{\"error\": \"invalid_grant\"}".into())
                    }
                } else {
                    let now = format!("Authorization: Bearer t{}\r\n", good.load(Ordering::SeqCst));
                    let ok = request.contains(&now) && !request.contains("/forbidden");
                    seen.lock().push(request);
                    if ok {
                        ("200 OK", "in".to_string())
                    } else {
                        ("401 Unauthorized", "out".to_string())
                    }
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        api
    }

    fn rule(&self, password: &str, tools: &[&str]) -> SessionRule {
        rule(
            Credential::OAuth2(Box::new(OAuth2 {
                grant: Grant::Password,
                token_url: format!("http://127.0.0.1:{}/token", self.port),
                client_id: "app".into(),
                username: "ann".into(),
                password: password.into(),
                ..OAuth2::default()
            })),
            tools,
        )
    }

    fn send(&self, shared: &Shared, tool: &'static str, path: &str) -> Upstream {
        let _tool = tool_scope(tool);
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            self.port
        );
        send_raw(shared, "127.0.0.1", self.port, request.as_bytes())
    }

    fn asked(&self) -> usize {
        self.token_requests.lock().len()
    }
}

fn read_request(stream: &mut TcpStream) -> String {
    let mut request = Vec::new();
    let mut buf = [0u8; 4096];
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
            return String::from_utf8_lossy(&request).into_owned();
        }
    }
}

fn rule(credential: Credential, tools: &[&str]) -> SessionRule {
    SessionRule {
        name: "log in".into(),
        action: AUTH_ACTION.into(),
        tools: tools.iter().map(|t| t.to_string()).collect(),
        auth: Some(credential.into()),
        ..SessionRule::new()
    }
}

fn status(up: &Upstream) -> String {
    util::parse_http(up.resp.as_deref().unwrap_or_default()).status
}

/// Scanner requests sent together: one token request, to the very host the
/// rule is for, and every request is let in. No secret is logged.
#[test]
fn a_token_is_asked_for_once_and_used_by_every_request() {
    let (api, shared) = (Api::new(), Shared::in_memory());
    (shared.session.rules.lock()).push(api.rule(PASSWORD, &["Scanner", "Repeater"]));
    shared.session.tracer.set_on(true);
    std::thread::scope(|s| {
        for n in 0..8 {
            let (api, shared) = (&api, &shared);
            s.spawn(move || {
                let up = api.send(shared, "Scanner", &format!("/item/{n}"));
                assert_eq!(status(&up), "200", "{:?}", up.error);
            });
        }
    });
    assert_eq!(status(&api.send(&shared, "Repeater", "/me")), "200");
    assert_eq!(api.asked(), 1);
    // Not a tool of the rule.
    assert_eq!(status(&api.send(&shared, "Intruder", "/me")), "401");
    let told = format!(
        "{:?}\n{}",
        shared.session.tracer.traces(),
        shared.events.lock().join("\n")
    );
    assert!(told.contains("applied authentication: OAuth 2.0"), "{told}");
    assert!(!told.contains(PASSWORD), "{told}");
}

/// A token that ends in the middle: the refused request is sent again with
/// a new one, once. An address that refuses the new token too is not worth
/// a token at each request.
#[test]
fn a_refused_token_is_renewed_and_the_request_sent_again() {
    let (api, shared) = (Api::new(), Shared::in_memory());
    (shared.session.rules.lock()).push(api.rule(PASSWORD, &["Scanner"]));
    assert_eq!(status(&api.send(&shared, "Scanner", "/a")), "200");
    // The server's session ends; the token is too young to be renewed.
    api.good.store(7, Ordering::SeqCst);
    assert_eq!(status(&api.send(&shared, "Scanner", "/a")), "401");
    assert_eq!(api.asked(), 1);
    let later = || oauth_tokens(&shared).backdate(Duration::from_secs(60));
    later();
    assert_eq!(status(&api.send(&shared, "Scanner", "/a")), "200");
    assert_eq!(api.asked(), 2);
    for _ in 0..3 {
        later();
        assert_eq!(status(&api.send(&shared, "Scanner", "/forbidden")), "401");
    }
    assert_eq!(
        api.asked(),
        3,
        "one new token for an address that refuses it"
    );
}

/// With a wrong password the requests are not sent, and the endpoint is
/// asked once, not once for each of them.
#[test]
fn a_wrong_password_is_tried_once_and_stops_the_requests() {
    let (api, shared) = (Api::new(), Shared::in_memory());
    (shared.session.rules.lock()).push(api.rule("wrong-value", &["Scanner"]));
    for n in 0..10 {
        let up = api.send(&shared, "Scanner", &format!("/item/{n}"));
        assert!(up.resp.is_none());
        let error = up.error.unwrap_or_default();
        assert!(error.contains("'log in' could not apply authentication"));
        assert!(error.contains("answered 400: invalid_grant"), "{error}");
        assert!(!error.contains("wrong-value"), "{error}");
    }
    assert_eq!(api.asked(), 1);
    assert!(api.seen.lock().is_empty(), "nothing went out without it");
}

/// The Proxy's request goes through once; the 401 is the client's, and the
/// next request has a new token.
#[test]
fn a_proxied_request_with_a_refused_token_renews_it_for_the_next() {
    let (api, shared) = (Api::new(), Shared::in_memory());
    (shared.session.rules.lock()).push(api.rule(PASSWORD, &["Proxy"]));
    let request = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", api.port);
    let apply = || {
        let out = apply_session_rules(&shared, request.as_bytes(), 80, false).unwrap();
        util::get_header(&util::parse_http(&out).headers, "Authorization").unwrap()
    };
    assert_eq!(apply(), "Bearer t1");
    assert_eq!(apply(), "Bearer t1");
    let carried = format!("GET / HTTP/1.1\r\nAuthorization: {}\r\n\r\n", apply());
    let answered = |status: &str| {
        let response = format!("HTTP/1.1 {status}\r\n\r\n");
        rule_auth::proxied(&shared, carried.as_bytes(), response.as_bytes());
    };
    oauth_tokens(&shared).backdate(Duration::from_secs(60));
    answered("403 Forbidden");
    assert_eq!(apply(), "Bearer t1");
    answered("401 Unauthorized");
    assert_eq!(apply(), "Bearer t2");
}

/// A scan's payload in the place of the credential stays there, and its 401
/// is no reason for a new token.
#[test]
fn an_audits_payload_is_not_replaced_by_the_credential() {
    let (api, shared) = (Api::new(), Shared::in_memory());
    (shared.session.rules.lock()).push(api.rule(PASSWORD, &["Scanner"]));
    (shared.session.rules.lock()).push(rule(
        Credential::ApiKey(ApiKey {
            name: "key".into(),
            value: "of-the-user".into(),
            in_query: true,
            fetch: None,
        }),
        &["Scanner"],
    ));
    let base = format!(
        "GET /a?key=1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer old\r\nConnection: close\r\n\r\n",
        api.port
    );
    let _audit = audit_of(base.as_bytes());
    let send = |request: &str| {
        let _tool = tool_scope("Scanner");
        send_raw(&shared, "127.0.0.1", api.port, request.as_bytes());
        api.seen.lock().last().unwrap().clone()
    };
    let sent = send(&base);
    assert!(sent.starts_with("GET /a?key=of-the-user "), "{sent}");
    assert!(sent.contains("Authorization: Bearer t1\r\n"), "{sent}");
    let sent = send(&base.replace("Bearer old", "Bearer '--"));
    assert!(sent.contains("Authorization: Bearer '--\r\n"), "{sent}");
    let sent = send(&base.replace("key=1", "key=%27"));
    assert!(sent.starts_with("GET /a?key=%27 "), "{sent}");
    assert_eq!(api.asked(), 1);
}

/// An Intruder attack, and a value taken from a macro's answer.
#[test]
fn a_method_without_a_server_works_for_an_attack_and_from_a_macro() {
    let shared = Shared::in_memory();
    let basic = Credential::Basic(Basic {
        username: "ann".into(),
        password: "{pin}".into(),
    });
    shared.session.rules.lock().push(rule(basic, &["Intruder"]));
    let step = crate::macros::parse("GET /login HTTP/1.1\nHost: h.test").remove(0);
    let answer = crate::macros::Answer::of(
        &step,
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"pin\": \"1234\"}".to_vec(),
    );
    *(shared.tool_state.get_or_insert::<MacroLastResponse>()).lock() = answer;
    let out = apply_session_rules_for(
        &shared,
        &SendContext::capture(),
        "Intruder",
        b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n",
        80,
        false,
    )
    .unwrap();
    let sent = String::from_utf8(out).unwrap();
    let expected = format!("Authorization: Basic {}\r\n", util::b64_encode(b"ann:1234"));
    assert!(sent.contains(&expected), "{sent}");
}

/// A fetched API key: one request gets it, a 401 renews it in its own
/// header.
#[test]
fn a_fetched_key_is_renewed_in_its_own_place() {
    let (api, shared) = (Api::new(), Shared::in_memory());
    shared.session.rules.lock().push(rule(
        Credential::ApiKey(ApiKey {
            name: "X-Session".into(),
            fetch: Some(Fetch {
                url: format!("http://127.0.0.1:{}/token", api.port),
                body: format!("password={PASSWORD}"),
                path: "access_token".into(),
                ..Fetch::default()
            }),
            ..ApiKey::default()
        }),
        &["Scanner"],
    ));
    // The API wants a bearer token, so every answer is a 401.
    api.send(&shared, "Scanner", "/a");
    api.send(&shared, "Scanner", "/a");
    assert_eq!(api.asked(), 1);
    oauth_tokens(&shared).backdate(Duration::from_secs(60));
    api.send(&shared, "Scanner", "/a");
    assert_eq!(api.asked(), 2);
    let seen = api.seen.lock();
    let keys: Vec<Option<String>> = (seen.iter())
        .map(|r| util::get_header(&util::parse_http(r.as_bytes()).headers, "X-Session"))
        .collect();
    let keys: Vec<&str> = keys.iter().map(|k| k.as_deref().unwrap_or("")).collect();
    assert_eq!(keys, ["t1", "t1", "t1", "t2"]);
}
