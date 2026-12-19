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
        post_response_script: r#"
            const data = pm.response.json();
            pm.environment.set("token", data.auth.token);
            pm.collectionVariables.set('uid', data.users[0].id + "");
            pm.test("ok", function () { pm.response.to.have.status(200); });
        "#
        .into(),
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
        pre_request_script: r#"
            let ts = Date.now();
            pm.variables.set("sig", btoa("k:" + pm.environment.get("user")));
            pm.request.headers.add({key: "X-Ts", value: `t-${pm.variables.get("user")}`});
            pm.request.headers.remove("X-Drop");
            var who = pm.environment.has("user") ? "yes" : "no"
            pm.environment.set("who", who)
            unknownThing.call();
        "#
        .into(),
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
    let mut run = ScriptRun {
        vars: &mut v,
        tests: Vec::new(),
        request: Some(&mut req),
        response: Some(resp),
    };
    let notes = run_script(
        "pm.globals.set('csrf', pm.response.headers.get('x-csrf')); postman.setEnvironmentVariable('code', pm.response.code); pm.variables.set('body', responseBody); pm.variables.set('ok', pm.response.code === 201 && 'y')",
        &mut run,
    );
    assert!(notes.is_empty(), "{notes:?}");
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
        op.post_response_script,
        "pm.environment.set('f', 'x')\npm.environment.set('token', pm.response.json().t)"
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
