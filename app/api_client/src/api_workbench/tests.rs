use super::*;

fn text(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).into_owned()
}

fn vars(pairs: &[(&str, &str)]) -> Vars {
    let mut v = Vars::default();
    for (k, val) in pairs {
        v.set(k, val);
    }
    v
}

#[test]
fn variables_resolve_and_unknown_ones_stay() {
    let v = vars(&[("host", "api.test"), ("id", "7")]);
    assert_eq!(
        resolve("GET /u/{{id}} {{ host }} {{nope}}", &v),
        "GET /u/7 api.test {{nope}}"
    );
    assert_eq!(
        unresolved("{{id}} {{nope}} {{$guid}} {{nope}}", &v),
        ["nope"]
    );
    let g = resolve("{{$guid}}", &v);
    assert_eq!(g.len(), 36, "{g}");
    assert!(resolve("{{$timestamp}}", &v).parse::<u64>().is_ok());
    assert!(resolve("{{$isoTimestamp}}", &v).ends_with('Z'));
    assert_eq!(resolve("a {{ b", &v), "a {{ b");
}

#[test]
fn bulk_lines_in_both_styles_and_disabled_rows() {
    assert_eq!(
        parse_bulk("id=5\nname: Bob\n// off=1\n# also off\n\nemail = a@b.c"),
        [
            ("id".to_string(), "5".to_string()),
            ("name".to_string(), "Bob".to_string()),
            ("email".to_string(), "a@b.c".to_string())
        ]
    );
    assert_eq!(
        parse_headers("X-Tenant: 3\nbad line\n//X-Off: 1"),
        [("X-Tenant".to_string(), "3".to_string())]
    );
}

#[test]
fn bulk_params_reach_query_form_and_nested_json() {
    let p = parse_bulk("id=42\nname=a b");
    let q = apply_params(b"GET /u?id=1&x=2 HTTP/1.1\r\nHost: h\r\n\r\n", &p);
    assert!(
        text(&q).starts_with("GET /u?id=42&x=2 HTTP/1.1\r\n"),
        "{}",
        text(&q)
    );
    let f = apply_params(
        b"POST /f HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nname=zz",
        &p,
    );
    assert!(
        text(&f).ends_with("Content-Length: 10\r\n\r\nname=a%20b"),
        "{}",
        text(&f)
    );
    let j = apply_params(
        b"PUT /j HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"user\":{\"id\":1,\"tags\":[]},\"q\":1}",
        &p,
    );
    let body = text(&j);
    let body = body.split("\r\n\r\n").nth(1).unwrap();
    let doc: Value = serde_json::from_str(body).unwrap();
    assert_eq!(doc["user"]["id"], 42);
    assert_eq!(doc["q"], 1);
}

#[test]
fn each_auth_kind_is_applied_with_variables() {
    let raw = b"GET /a?x=1 HTTP/1.1\r\nHost: h\r\nAuthorization: old\r\n\r\n";
    let v = vars(&[("tok", "T1")]);
    let b = apply_auth(
        raw,
        &ApiAuth::Bearer {
            token: "{{tok}}".into(),
        },
        &v,
    );
    assert!(text(&b).contains("Authorization: Bearer T1\r\n") && !text(&b).contains("old"));
    let basic = apply_auth(
        raw,
        &ApiAuth::Basic {
            username: "u".into(),
            password: "p".into(),
        },
        &v,
    );
    assert!(
        text(&basic).contains("Authorization: Basic dTpw\r\n"),
        "{}",
        text(&basic)
    );
    let hk = apply_auth(
        raw,
        &ApiAuth::ApiKey {
            name: "X-Api-Key".into(),
            value: "k".into(),
            in_query: false,
        },
        &v,
    );
    assert!(text(&hk).contains("X-Api-Key: k\r\n"));
    let qk = apply_auth(
        raw,
        &ApiAuth::ApiKey {
            name: "api_key".into(),
            value: "k 1".into(),
            in_query: true,
        },
        &v,
    );
    assert!(
        text(&qk).starts_with("GET /a?x=1&api_key=k%201 HTTP/1.1"),
        "{}",
        text(&qk)
    );
    assert_eq!(apply_auth(raw, &ApiAuth::None, &v), raw.to_vec());
}

#[test]
fn a_post_response_script_hands_a_token_to_the_next_request() {
    let ws = ApiWorkspace {
        auth: ApiAuth::Bearer {
            token: "{{token}}".into(),
        },
        ..ApiWorkspace::default()
    };
    let login = Operation {
        name: "POST login".into(),
        raw: b"POST /login HTTP/1.1\r\nHost: h\r\n\r\n".to_vec(),
        post_response_scripts: vec![
            r#"
            const data = pm.response.json();
            pm.environment.set("token", data.auth.token);
            pm.collectionVariables.set('uid', data.users[0].id + "");
            pm.test("ok", function () { pm.response.to.have.status(200); });
        "#
            .into(),
        ],
        ..Operation::default()
    };
    let me = Operation {
        name: "GET me".into(),
        raw: b"GET /users/{{uid}} HTTP/1.1\r\nHost: h\r\n\r\n".to_vec(),
        ..Operation::default()
    };
    let mut v = Vars::default();
    let mut notes = Vec::new();
    let sent = prepare(&login, &ws, &mut v, &mut notes);
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"auth\":{\"token\":\"abc\"},\"users\":[{\"id\":9}]}";
    let results = after(&login, &ws, &mut v, &sent, resp, &mut notes);
    notes.extend(results.iter().map(TestResult::line));
    assert_eq!(v.get("token"), Some("abc"));
    assert_eq!(v.get("uid"), Some("9"));
    let next = text(&prepare(&me, &ws, &mut v, &mut notes));
    assert!(next.starts_with("GET /users/9 HTTP/1.1\r\n"), "{next}");
    assert!(next.contains("Authorization: Bearer abc\r\n"), "{next}");
    assert_eq!(notes, ["PASS POST login: ok"]);
}

#[test]
fn a_pre_request_script_sets_headers_and_variables() {
    let op = Operation {
        name: "GET x".into(),
        raw: b"GET /x?sig={{sig}} HTTP/1.1\r\nHost: h\r\nX-Drop: 1\r\n\r\n".to_vec(),
        pre_request_scripts: vec![
            r#"
            let ts = Date.now();
            pm.variables.set("sig", btoa("k:" + pm.environment.get("user")));
            pm.request.headers.add({key: "X-Ts", value: `t-${pm.variables.get("user")}`});
            pm.request.headers.remove("X-Drop");
            var who = pm.environment.has("user") ? "yes" : "no"
            pm.environment.set("who", who)
            unknownThing.call();
        "#
            .into(),
        ],
        ..Operation::default()
    };
    let mut v = vars(&[("user", "bob")]);
    let mut notes = Vec::new();
    let sent = text(&prepare(&op, &ApiWorkspace::default(), &mut v, &mut notes));
    assert!(
        sent.starts_with("GET /x?sig=azpib2I= HTTP/1.1\r\n"),
        "{sent}"
    );
    assert!(
        sent.contains("X-Ts: t-bob\r\n") && !sent.contains("X-Drop"),
        "{sent}"
    );
    assert_eq!(v.get("who"), Some("yes"));
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0].contains("unknownThing is not defined"),
        "{notes:?}"
    );
}

#[test]
fn response_headers_code_and_legacy_calls() {
    let mut v = Vars::default();
    let mut req = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
    let resp = b"HTTP/1.1 201 Created\r\nX-Csrf: c1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nab=1\r\n0\r\n\r\n";
    let out = scripts::run_script(
        "pm.globals.set('csrf', pm.response.headers.get('x-csrf')); postman.setEnvironmentVariable('code', pm.response.code); pm.variables.set('body', responseBody); pm.variables.set('ok', pm.response.code === 201 && 'y')",
        &mut v,
        &mut req,
        Some(&Answer::from(&resp[..])),
        &ScriptRules::default(),
        &mut NoSending,
    );
    assert!(out.notes.is_empty(), "{:?}", out.notes);
    assert_eq!(v.get("csrf"), Some("c1"));
    assert_eq!(v.get("code"), Some("201"));
    assert_eq!(v.get("body"), Some("ab=1"));
    assert_eq!(v.get("ok"), Some("y"));
}

#[test]
fn a_postman_collection_gives_its_workspace_and_item_scripts() {
    let doc = r#"{"info": {"name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
      "variable": [{"key": "base", "value": "http://shop.test"}, {"key": "token", "value": ""}],
      "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{token}}", "type": "string"}]},
      "event": [{"listen": "prerequest", "script": {"exec": ["pm.variables.set('a', '1')"]}}],
      "item": [
        {"name": "f", "event": [{"listen": "test", "script": {"exec": ["pm.environment.set('f', 'x')"]}}],
         "auth": {"type": "apikey", "apikey": [{"key": "key", "value": "X-K"}, {"key": "value", "value": "v"}]},
         "item": [
          {"name": "login", "request": {"method": "POST", "url": "{{base}}/login",
            "header": [{"key": "X-T", "value": "{{token}}"}],
            "body": {"mode": "urlencoded", "urlencoded": [{"key": "u", "value": "{{user}} x"}]}},
           "event": [{"listen": "test", "script": {"exec": ["pm.environment.set('token', pm.response.json().t)"]}}]}]}
      ]}"#;
    let ws = postman_workspace(doc).unwrap();
    assert_eq!(ws.variables.len(), 2);
    assert_eq!(
        ws.auth,
        ApiAuth::Bearer {
            token: "{{token}}".into()
        }
    );
    assert_eq!(ws.pre_request_script, "pm.variables.set('a', '1')");
    let reqs = crate::api_defs::requests_with(doc, None, &[]).unwrap();
    let op = Operation::from(reqs[0].clone());
    assert_eq!(
        op.post_response_scripts,
        [
            "pm.environment.set('f', 'x')",
            "pm.environment.set('token', pm.response.json().t)"
        ]
    );
    assert_eq!(
        op.auth,
        Some(ApiAuth::ApiKey {
            name: "X-K".into(),
            value: "v".into(),
            in_query: false
        })
    );
    let raw = text(&op.raw);
    assert!(
        raw.contains("X-T: {{token}}\r\n") && raw.ends_with("u={{user}}%20x"),
        "{raw}"
    );
    assert!(postman_workspace(r#"{"openapi": "3.0.0"}"#).is_none());

    let marked = format!("\u{feff}{doc}");
    let (_, merged) = load_definition(&marked, None, &ApiWorkspace::default()).unwrap();
    assert_eq!((merged.variables, merged.auth), (ws.variables, ws.auth));
}

#[test]
fn environment_files_and_plain_objects() {
    let env = r#"{"name": "dev", "values": [{"key": "a", "value": "1", "enabled": true}, {"key": "b", "value": 2, "enabled": false}]}"#;
    let got = environment_vars(env).unwrap();
    assert_eq!(
        got[1],
        ApiVar {
            name: "b".into(),
            value: "2".into(),
            enabled: false
        }
    );
    let plain = environment_vars(r#"{"host": "h", "n": 3}"#).unwrap();
    assert_eq!(plain.len(), 2);
    let ws: ApiWorkspace = serde_json::from_str(
        r#"{"auth": {"type": "basic", "username": "u"}, "disabled": ["GET a"]}"#,
    )
    .unwrap();
    assert_eq!(
        ws.auth,
        ApiAuth::Basic {
            username: "u".into(),
            password: String::new()
        }
    );
    let ops = [
        Operation {
            name: "GET a".into(),
            ..Operation::default()
        },
        Operation {
            name: "GET b".into(),
            ..Operation::default()
        },
    ];
    assert_eq!(
        enabled(&ops, &ws)
            .map(|o| o.name.as_str())
            .collect::<Vec<_>>(),
        ["GET b"]
    );
}

/// #1752: ES512 and EdDSA with the keys of the RFCs (RFC 7520 section 3.2,
/// RFC 8037 appendix A.1), as PEM or JWK text in the secret. What is signed
/// verifies with the RFC's public half.
#[test]
fn a_jwt_is_signed_with_a_p521_and_an_ed25519_key() {
    use base64::Engine;
    let rfc: Value =
        serde_json::from_str(include_str!("../../../support/src/jose_rfc_vectors.json")).unwrap();
    for (algorithm, alg, jwk) in [
        ("ES512", "ES512", &rfc["rfc7520_4_3"]["jwk"]),
        ("es512", "ES512", &rfc["rfc7520_4_3"]["jwk"]),
        ("EdDSA", "EdDSA", &rfc["rfc8037"]["a1_private_jwk"]),
        ("eddsa", "EdDSA", &rfc["rfc8037"]["a1_private_jwk"]),
    ] {
        let token = sign_jwt(algorithm, jwk.to_string().as_bytes(), r#"{"sub":"alice"}"#).unwrap();
        let (input, signature) = token.rsplit_once('.').unwrap();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header: Value =
            serde_json::from_slice(&b64.decode(input.split('.').next().unwrap()).unwrap()).unwrap();
        assert_eq!(header, serde_json::json!({"alg": alg, "typ": "JWT"}));
        let key = webprobe_support::jose::parse_key(&jwk.to_string()).unwrap();
        let public = webprobe_support::jose::parse_key(&key.public_pem()).unwrap();
        let signature = b64.decode(signature).unwrap();
        assert!(
            public.verify(alg, input.as_bytes(), &signature).unwrap(),
            "{algorithm}"
        );
        // The same key as PEM would do: here its public half cannot sign.
        assert!(sign_jwt(algorithm, key.public_pem().as_bytes(), "{}").is_err());
    }
    // A key of another kind is refused, and the error does not quote it.
    let wrong = sign_jwt(
        "ES512",
        rfc["rfc8037"]["a1_private_jwk"].to_string().as_bytes(),
        "{}",
    )
    .unwrap_err();
    assert!(wrong.0.contains("cannot be used with ES512"), "{}", wrong.0);
    assert!(!wrong.0.contains("nWGxne"), "{}", wrong.0);
}

#[test]
fn a_jwt_is_signed_per_request_and_cookies_merge() {
    // The RFC 7515 / jwt.io HS256 example key and claims.
    let tok = sign_jwt(
        "HS256",
        b"your-256-bit-secret",
        r#"{"sub":"1234567890","name":"John Doe","iat":1516239022}"#,
    )
    .unwrap();
    let parts: Vec<&str> = tok.split('.').collect();
    assert_eq!(parts.len(), 3);
    let claims =
        util::b64_decode(&parts[1].replace('-', "+").replace('_', "/")).unwrap_or_default();
    let claims = String::from_utf8_lossy(&claims).into_owned();
    assert!(claims.contains("John Doe"), "{claims}");
    let again = sign_jwt(
        "hs256",
        b"your-256-bit-secret",
        r#"{"sub":"1234567890","name":"John Doe","iat":1516239022}"#,
    )
    .unwrap();
    assert_eq!(tok, again);
    assert!(sign_jwt("RS256", b"k", "{}").is_err());
    assert!(sign_jwt("HS256", b"k", "{nope").is_err());
    let auth = ApiAuth::Jwt {
        algorithm: "HS512".into(),
        secret: "{{key}}".into(),
        secret_base64: false,
        payload: r#"{"sub": "{{user}}", "iat": {{$timestamp}}}"#.into(),
        prefix: "Bearer".into(),
    };
    let v = vars(&[("key", "s3cret"), ("user", "bob")]);
    let out = text(&apply_auth(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n", &auth, &v));
    assert!(out.contains("Authorization: Bearer eyJ"), "{out}");
    let mut notes = Vec::new();
    let bad = ApiAuth::Jwt {
        algorithm: "HS256".into(),
        secret: "x".into(),
        secret_base64: false,
        payload: "[".into(),
        prefix: String::new(),
    };
    let same = apply_auth_noted(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n", &bad, &v, &mut notes);
    assert!(
        !text(&same).contains("Authorization") && notes.len() == 1,
        "{notes:?}"
    );
    let c = text(&apply_auth(
        b"GET / HTTP/1.1\r\nHost: h\r\nCookie: a=1; sid=old\r\n\r\n",
        &ApiAuth::Cookie {
            cookies: "sid={{user}}; lang=en".into(),
        },
        &v,
    ));
    assert!(c.contains("Cookie: a=1; sid=bob; lang=en\r\n"), "{c}");
}

#[test]
fn pm_tests_pass_fail_or_are_not_run() {
    let op = Operation {
        name: "GET u".into(),
        ..Operation::default()
    };
    let ws = ApiWorkspace {
        post_response_script: r#"
pm.test("status is 200", function () {
    pm.response.to.have.status(200);
    pm.response.to.be.ok;
    pm.response.to.have.header("Content-Type");
    pm.response.to.be.json;
});
pm.test("user fields", () => {
    const u = pm.response.json();
    pm.expect(u.name).to.eql("bob");
    pm.expect(u.roles).to.include("admin");
    pm.expect(u.age).to.be.above(18).and.below(99);
    pm.expect(u).to.have.property("id");
    pm.expect(u.name).to.be.a("string");
    pm.expect(u.missing).to.not.exist;
    pm.expect(u.roles).to.have.lengthOf(2);
});
pm.test("fails", function () { pm.expect(pm.response.code).to.equal(201); });
pm.test("not 404", function () { pm.response.to.not.be.notFound; });
pm.test("odd", function () { pm.response.to.have.jsonSchema({}); });
pm.expect(pm.response.json().id).to.eql(2);
"#
        .into(),
        ..ApiWorkspace::default()
    };
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":1,\"name\":\"bob\",\"age\":30,\"roles\":[\"user\",\"admin\"]}";
    let mut v = Vars::default();
    let mut notes = Vec::new();
    let got = after(
        &op,
        &ws,
        &mut v,
        b"GET /u HTTP/1.1\r\n\r\n",
        resp,
        &mut notes,
    );
    let lines: Vec<String> = got.iter().map(TestResult::line).collect();
    assert_eq!(lines[0], "PASS GET u: status is 200");
    assert_eq!(lines[1], "PASS GET u: user fields");
    assert!(
        lines[2].starts_with("FAIL GET u: fails: AssertionError: expected 200 to equal 201"),
        "{lines:?}"
    );
    assert_eq!(lines[3], "PASS GET u: not 404");
    assert!(lines[4].starts_with("NOT RUN GET u: odd:"), "{lines:?}");
    assert!(
        lines[5].starts_with("FAIL GET u: pm.expect(pm.response.json().id).to.eql(2)"),
        "{lines:?}"
    );
    assert_eq!(got.len(), 6);
    assert!(notes.is_empty(), "{notes:?}");
}

/// A token that expires mid-audit: the scanner's refused request logs in
/// again and is resent; a later request with the old token gets the new
/// one without another login; a forged token is left alone.
#[test]
fn an_expired_token_is_refreshed_for_the_scanner() {
    use crate::net::Shared;
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let logins = Arc::new(AtomicU32::new(0));
    let served = logins.clone();
    std::thread::spawn(move || {
        for socket in listener.incoming() {
            let Ok(mut socket) = socket else { break };
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match socket.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            let text = String::from_utf8_lossy(&req).to_string();
            let (status, body) = if text.starts_with("POST /login") {
                let n = served.fetch_add(1, Ordering::SeqCst) + 1;
                ("200 OK", format!("{{\"token\":\"t{n}\"}}"))
            } else {
                // Only the newest token is good.
                let good = format!("Bearer t{}", served.load(Ordering::SeqCst));
                let auth = text
                    .lines()
                    .find_map(|l| l.strip_prefix("Authorization: "))
                    .unwrap_or("");
                if auth == good {
                    ("200 OK", "{\"ok\":true}".to_string())
                } else {
                    ("401 Unauthorized", "{}".to_string())
                }
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(resp.as_bytes());
        }
    });

    let host = format!("127.0.0.1:{port}");
    let ops = vec![
        Operation {
            name: "POST login".into(),
            raw: format!("POST /login HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n")
                .into_bytes(),
            post_response_scripts: vec![
                "pm.environment.set(\"token\", pm.response.json().token);".into(),
            ],
            ..Operation::default()
        },
        Operation {
            name: "GET data".into(),
            raw: format!("GET /data HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
            ..Operation::default()
        },
    ];
    let ws = ApiWorkspace {
        auth: ApiAuth::Bearer {
            token: "{{token}}".into(),
        },
        ..ApiWorkspace::default()
    };
    assert_eq!(
        session::login_operations(&ops, &ws)
            .iter()
            .map(|o| o.name.as_str())
            .collect::<Vec<_>>(),
        ["POST login"]
    );
    let shared = Shared::in_memory();
    let run = run_operations(&shared, &ops, &ws, &|| false, &mut |_| {});
    assert!(run.entries.is_empty() && logins.load(Ordering::SeqCst) == 0);
    let run = run_operations(&shared, &ops, &ws, &|| true, &mut |_| {});
    assert_eq!(run.vars.get("token"), Some("t1"));
    let mut log = Vec::new();
    session::install(&shared, &ops, &ws, &run, &mut |l| log.push(l));
    assert!(log[0].contains("POST login"), "{log:?}");

    let status =
        |up: &crate::net::Upstream| util::parse_http(up.resp.as_deref().unwrap_or_default()).status;
    let old = format!("GET /data HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer t1\r\n\r\n");
    // The token expires: a second login elsewhere makes t1 stale.
    crate::crawl::fetch_request(&shared, false, &ops[0].raw).expect("login");
    assert_eq!(logins.load(Ordering::SeqCst), 2);
    let _scanner = crate::net::tool_scope("Scanner");
    let up = crate::net::send_raw(&shared, "127.0.0.1", port, old.as_bytes());
    assert_eq!(
        status(&up),
        "200",
        "refused request resent with a fresh token"
    );
    assert_eq!(
        logins.load(Ordering::SeqCst),
        3,
        "one login for the refresh"
    );
    let up = crate::net::send_raw(&shared, "127.0.0.1", port, old.as_bytes());
    assert_eq!(status(&up), "200", "an old token gets the current one");
    assert_eq!(logins.load(Ordering::SeqCst), 3, "no further login");
    let forged = old.replace("Bearer t1", "Bearer forged");
    let up = crate::net::send_raw(&shared, "127.0.0.1", port, forged.as_bytes());
    assert_eq!(status(&up), "401", "a forged token is left alone");
    let bare = format!("GET /data HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let up = crate::net::send_raw(&shared, "127.0.0.1", port, bare.as_bytes());
    assert_eq!(
        status(&up),
        "401",
        "a request without the credential stays without"
    );
    assert_eq!(logins.load(Ordering::SeqCst), 3);
    // Excluded while the audit runs: a stale token no longer signs in.
    crate::crawl::fetch_request(&shared, false, &ops[0].raw).expect("login");
    exclude(&shared, &format!("http://{host}/login"));
    std::thread::sleep(session::MIN_GAP);
    let stale = old.replace("Bearer t1", "Bearer t3");
    let up = crate::net::send_raw(&shared, "127.0.0.1", port, stale.as_bytes());
    assert_eq!(status(&up), "401");
    assert_eq!(logins.load(Ordering::SeqCst), 4, "the one made here only");
    let told = "signing in again: POST login: left out, the scope excludes it";
    let events = crate::net::event_log_rows(&shared);
    assert!(events.iter().any(|e| e.message.contains(told)));
    crate::net::clear_api_sessions(&shared);
}

/// Exclude `url`, as headless `--scope-exclude-urls` does.
fn exclude(shared: &crate::net::Shared, url: &str) {
    let mut scope = shared.scope.lock();
    scope.import_url_list(url, false);
    *scope = crate::net::ScopeRules::with_advanced(
        scope.rules().to_vec(),
        scope.advanced_rules().to_vec(),
        true,
    );
}

#[test]
fn a_session_refresh_setting_round_trips_and_defaults_stay_out() {
    let ws = ApiWorkspace::default();
    assert!(
        !serde_json::to_string(&ws)
            .expect("json")
            .contains("session")
    );
    let ws: ApiWorkspace = serde_json::from_str(
        r#"{"session": {"operations": ["POST login"], "on_status": [401, 403], "every_secs": 600}}"#,
    )
    .expect("parse");
    assert_eq!(ws.session.on_status, [401, 403]);
    assert_eq!(ws.session.every_secs, 600);
    // The caller's setting survives merging with a collection.
    let coll = r#"{"info": {"schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"}, "item": [{"name": "a", "request": {"method": "GET", "url": "http://h/a"}}]}"#;
    let (_, merged) = load_definition(coll, None, &ws).expect("collection");
    assert_eq!(merged.session, ws.session);
}

#[test]
fn a_requests_own_noauth_keeps_the_workspace_auth_off() {
    let op = Operation {
        name: "POST login".into(),
        raw: b"POST /login HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n".to_vec(),
        auth: Some(ApiAuth::None),
        ..Operation::default()
    };
    let ws = ApiWorkspace {
        auth: ApiAuth::Bearer {
            token: "abc".into(),
        },
        ..ApiWorkspace::default()
    };
    let mut v = Vars::default();
    let raw = prepare(&op, &ws, &mut v, &mut Vec::new());
    assert!(!text(&raw).contains("Authorization"), "{}", text(&raw));
    let inherit = Operation { auth: None, ..op };
    let raw = prepare(&inherit, &ws, &mut v, &mut Vec::new());
    assert!(text(&raw).contains("Authorization: Bearer abc"));
}

/// #1844: every auth type in both of Postman's forms, by what is sent. A type
/// the scan cannot apply uses the scan's own auth and says so.
#[test]
fn a_requests_own_auth_is_sent_or_a_note_says_why_not() {
    use serde_json::json;
    let own = |auth: Value| {
        let coll = json!({"info": {"schema": "https://schema.getpostman.com/json/collection/v2.0.0/collection.json"},
            "item": [{"name": "a", "request": {"method": "GET", "url": "http://h/a", "auth": auth}}]});
        let ws = ApiWorkspace {
            auth: ApiAuth::Bearer {
                token: "SCAN".into(),
            },
            ..ApiWorkspace::default()
        };
        let (ops, merged) = load_definition(&coll.to_string(), None, &ws).unwrap();
        let mut vars = Vars::from_workspace(&merged);
        let raw = prepare(&ops[0], &merged, &mut vars, &mut Vec::new());
        (text(&raw), ops[0].notes.clone())
    };
    for (kind, fields, sent) in [
        (
            "bearer",
            json!({"token": "OWN"}),
            "Authorization: Bearer OWN\r\n",
        ),
        (
            "basic",
            json!({"username": "u", "password": "p"}),
            "Authorization: Basic dTpw\r\n",
        ),
        (
            "apikey",
            json!({"key": "X-K", "value": "v", "in": "header"}),
            "X-K: v\r\n",
        ),
        (
            "oauth2",
            json!({"accessToken": "T"}),
            "Authorization: Bearer T\r\n",
        ),
        (
            "oauth2",
            json!({"accessToken": "T", "headerPrefix": "Token ", "addTokenTo": "header"}),
            "Authorization: Token T\r\n",
        ),
        (
            "oauth2",
            json!({"accessToken": "T", "addTokenTo": "queryParams"}),
            "GET /a?access_token=T HTTP/1.1\r\n",
        ),
    ] {
        let rows: Vec<Value> = fields
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| json!({"key": k, "value": v}))
            .collect();
        for form in [fields, Value::Array(rows)] {
            let mut auth = json!({"type": kind});
            auth[kind] = form;
            let (raw, notes) = own(auth.clone());
            assert!(raw.contains(sent), "{auth}: {raw}");
            assert!(!raw.contains("SCAN") && notes.is_empty(), "{auth}: {raw}");
        }
    }
    for kind in ["digest", "awsv4", "hawk", "ntlm", "oauth1", "oauth2"] {
        let (raw, notes) = own(json!({"type": kind}));
        assert!(raw.contains("Authorization: Bearer SCAN\r\n"), "{raw}");
        assert!(notes[0].contains(kind), "{notes:?}");
    }
    let (raw, notes) = own(json!({"type": "noauth"}));
    assert!(!raw.contains("Authorization") && notes.is_empty(), "{raw}");
}

/// A collection's auth that cannot be applied, with none set for the scan.
#[test]
fn a_collection_auth_that_is_not_supported_is_told() {
    let coll = r#"{"info": {"schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "auth": {"type": "digest"},
        "item": [{"name": "a", "request": {"method": "GET", "url": "http://h/a"}}]}"#;
    let (ops, _) = load_definition(coll, None, &ApiWorkspace::default()).unwrap();
    assert!(ops[0].notes[0].contains("digest"), "{:?}", ops[0].notes);
    let ws = ApiWorkspace {
        auth: ApiAuth::Bearer { token: "t".into() },
        ..ApiWorkspace::default()
    };
    let (ops, merged) = load_definition(coll, None, &ws).unwrap();
    assert!(ops[0].notes.is_empty() && merged.auth == ws.auth);
}

/// An endpoint that refuses even a fresh credential costs one login.
#[test]
fn an_endpoint_that_refuses_a_fresh_token_is_not_refreshed_for_again() {
    use crate::net::{AuthRefresher, Shared};
    let ops = vec![Operation {
        name: "GET data".into(),
        raw: b"GET /data HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n".to_vec(),
        ..Operation::default()
    }];
    let ws = ApiWorkspace {
        auth: ApiAuth::Jwt {
            algorithm: "HS256".into(),
            secret: "k".into(),
            secret_base64: false,
            payload: r#"{"jti": "{{$guid}}"}"#.into(),
            prefix: "Bearer".into(),
        },
        ..ApiWorkspace::default()
    };
    let shared = Shared::in_memory();
    let mut vars = Vars::default();
    let sent = prepare(&ops[0], &ws, &mut vars, &mut Vec::new());
    let entry = crate::net::HistEntry {
        host: "127.0.0.1".into(),
        req_raw: sent.clone().into(),
        ..Default::default()
    };
    let s = session::ApiSession::new(&shared, &ops, &ws, vars, &[entry]).expect("session");
    let again = s.refreshed(&sent, 401).expect("a fresh JWT");
    assert_ne!(again, sent);
    s.resent(&again, 401);
    std::thread::sleep(session::MIN_GAP);
    assert!(
        s.refreshed(&again, 401).is_none(),
        "not again for the same endpoint"
    );
    assert!(s.refreshed(&again, 500).is_none(), "500 is not an expiry");
}

/// A collection, a folder and a request may each declare the same name:
/// joined into one program they would be an error.
#[test]
fn scripts_from_each_level_stay_separate_and_run_from_the_outside_in() {
    let event = |n: &str| {
        serde_json::json!([{"listen": "test", "script": {"exec": [
            format!("const at = '{n}'"),
            "pm.environment.set('path', pm.environment.get('path') + at)"]}}])
    };
    let doc = serde_json::json!({
        "info": {"schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "variable": [{"key": "path", "value": "/"}],
        "event": event("c"),
        "item": [{"name": "f", "event": event("f"), "item": [
            {"name": "a", "event": event("r"),
             "request": {"method": "GET", "url": "http://api.test/a"}}]}],
    });
    let given = ApiWorkspace {
        post_response_script:
            "const at = 'w'\npm.environment.set('path', pm.environment.get('path') + at)".into(),
        ..ApiWorkspace::default()
    };
    let (ops, ws) = load_definition(&doc.to_string(), None, &given).unwrap();
    assert_eq!(ops[0].post_response_scripts.len(), 2);
    assert_eq!(ws.post_response_script, given.post_response_script);
    let mut v = Vars::from_workspace(&ws);
    let mut notes = Vec::new();
    after(
        &ops[0],
        &ws,
        &mut v,
        b"",
        b"HTTP/1.1 200 OK\r\n\r\n",
        &mut notes,
    );
    assert_eq!(v.get("path"), Some("/cwfr"), "{notes:?}");
}

#[test]
fn an_operation_that_the_scope_excludes_is_not_sent() {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let text = String::from_utf8_lossy(&buf[..n]).into_owned();
            let path = text.split(' ').nth(1).unwrap_or("").to_string();
            log.lock().unwrap().push(path);
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    let operation = |path: &str| Operation {
        name: format!("GET {path}"),
        raw: format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
        ..Operation::default()
    };
    let mut ops = [operation("/users"), operation("/reset")];
    ops[1].pre_request_scripts = vec!["notDefinedAnywhere()".into()];
    let shared = crate::net::Shared::in_memory();
    exclude(&shared, &format!("http://{host}/reset"));
    let mut lines = Vec::new();
    let ws = ApiWorkspace::default();
    let run = run_operations(&shared, &ops, &ws, &|| true, &mut |l| lines.push(l));
    let paths: Vec<&str> = run.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["/users"]);
    assert_eq!(*seen.lock().unwrap(), ["/users"]);
    assert_eq!(run.left_out, 1);
    // What went wrong in its script is told too.
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains("notDefinedAnywhere"), "{lines:?}");
    assert_eq!(lines[1], "GET /reset: left out, the scope excludes it");
}
