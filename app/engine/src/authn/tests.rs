use super::*;

const SECRET: &str = "secret-of-the-test";

fn no_token(_: &TokenSource, _: &Carried) -> Result<String, OAuthError> {
    Err(OAuthError::SignIn)
}

fn at(seconds: i64) -> Fresh {
    Fresh {
        now: time::OffsetDateTime::from_unix_timestamp(seconds).unwrap(),
        nonce: "nonce-1".into(),
    }
}

fn put(credential: &Credential, raw: &[u8]) -> Result<Vec<u8>, AuthError> {
    let put = credential.put(raw, &at(1_700_000_000), &no_token)?;
    Ok(put.expect("a place for it"))
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}

/// The credential replaces the one the request has, and what is odd about
/// the rest of the request stays.
#[test]
fn a_header_credential_replaces_the_old_one_and_nothing_else() {
    let raw = b"GET /a b?x=\xff HTTP/1.1\r\nHost: h.test\r\nauthorization: old\r\n folded\r\nno colon\nX: 1\r\n\r\nbody";
    let basic = Credential::Basic(Basic {
        username: "Aladdin".into(),
        password: "open sesame".into(),
    });
    // The value is the example of RFC 7617.
    assert_eq!(
        put(&basic, raw).unwrap(),
        b"GET /a b?x=\xff HTTP/1.1\r\nHost: h.test\r\nno colon\nX: 1\r\nAuthorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n\r\nbody".to_vec()
    );
    let bearer = Credential::Bearer(Bearer {
        token: format!(" {SECRET}\n"),
        fetch: None,
    });
    let sent = text(put(&bearer, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").unwrap());
    assert!(sent.contains(&format!("\r\nAuthorization: Bearer {SECRET}\r\n\r\n")));
}

#[test]
fn an_api_key_goes_into_its_header_or_its_parameter() {
    let key = |name: &str, in_query| {
        Credential::ApiKey(ApiKey {
            name: name.into(),
            value: "a b&c".into(),
            in_query,
            fetch: None,
        })
    };
    let line = |credential: &Credential, target: &str| {
        let raw = format!("GET {target} HTTP/1.1\r\nHost: h\r\n\r\n");
        let sent = text(put(credential, raw.as_bytes()).unwrap());
        sent.lines().next().unwrap().to_string()
    };
    let query = key("api key", true);
    let new = "api%20key=a%20b%26c";
    assert_eq!(line(&query, "/p"), format!("GET /p?{new} HTTP/1.1"));
    assert_eq!(line(&query, "/p?"), format!("GET /p?{new} HTTP/1.1"));
    assert_eq!(
        line(&query, "/p?a&&b=%"),
        format!("GET /p?a&&b=%&{new} HTTP/1.1")
    );
    assert_eq!(
        line(&query, "/p?api%20key=old&a=1&api%20key=older"),
        format!("GET /p?{new}&a=1 HTTP/1.1")
    );
    let sent = text(
        put(
            &key("X-Key", false),
            b"GET / HTTP/1.1\r\nx-key: old\r\n\r\n",
        )
        .unwrap(),
    );
    assert_eq!(sent, "GET / HTTP/1.1\r\nX-Key: a b&c\r\n\r\n");
}

/// What would start another header line is refused, and so is an empty
/// credential: the request would go out without one.
#[test]
fn a_credential_that_cannot_be_sent_is_an_error_without_its_value() {
    let raw = b"GET / HTTP/1.1\r\n\r\n";
    let bearer = |token: &str| {
        Credential::Bearer(Bearer {
            token: token.into(),
            fetch: None,
        })
    };
    let split = put(&bearer(&format!("{SECRET}\r\nX: 1")), raw).unwrap_err();
    assert_eq!(split, AuthError::Control("the credential"));
    assert_eq!(put(&bearer(""), raw), Err(AuthError::Missing("the token")));
    let named = |name: &str| {
        put(
            &Credential::ApiKey(ApiKey {
                name: name.into(),
                value: SECRET.into(),
                ..ApiKey::default()
            }),
            raw,
        )
    };
    assert_eq!(
        named("X: 1\r\nY"),
        Err(AuthError::HeaderName("X: 1\r\nY".into()))
    );
    assert!(named("").is_err());
}

#[test]
fn a_jwt_is_signed_for_the_time_of_the_request() {
    let mut jwt = JwtBearer {
        key: SECRET.into(),
        claims: r#"{"sub": "ann", "exp": 5}"#.into(),
        headers: r#"{"kid": "k1", "alg": "none"}"#.into(),
        ..JwtBearer::default()
    };
    let read = |token: &str| -> (Value, Value) {
        let parts: Vec<&str> = token.split('.').collect();
        let input = format!("{}.{}", parts[0], parts[1]);
        let mac = webprobe_support::jwt::hmac_for("HS256", SECRET.as_bytes(), input.as_bytes());
        assert_eq!(B64.decode(parts[2]).unwrap(), mac.unwrap());
        let json = |part: &str| serde_json::from_slice(&B64.decode(part).unwrap()).unwrap();
        (json(parts[0]), json(parts[1]))
    };
    let (header, claims) = read(&jwt.token(1000).unwrap());
    assert_eq!(header["alg"], "HS256", "a header field cannot unsign it");
    assert_eq!(header["kid"], "k1");
    assert_eq!(claims["iat"], 1000);
    assert_eq!(claims["exp"], 5, "a claim that is given stays");
    jwt.claims = "{}".into();
    assert_eq!(read(&jwt.token(1000).unwrap()).1["exp"], 1300);
    jwt.lifetime_secs = 0;
    assert_eq!(read(&jwt.token(1000).unwrap()).1, serde_json::json!({}));
    jwt.key = util::b64_encode(SECRET.as_bytes());
    jwt.key_base64 = true;
    read(&jwt.token(1000).unwrap());

    jwt.claims = "[]".into();
    assert_eq!(jwt.token(0), Err(AuthError::NotAnObject("claims")));
    jwt.claims = "{}".into();
    jwt.algorithm = "RS256".into();
    let why = jwt.token(0).unwrap_err().to_string();
    assert!(!why.contains(&jwt.key), "{why}");
}

fn every_method() -> Vec<Credential> {
    let fetch = Fetch {
        url: "https://id.test/login".into(),
        headers: vec![("X-Client".into(), SECRET.into())],
        body: format!("{{\"password\": \"{SECRET}\"}}"),
        ..Fetch::default()
    };
    vec![
        Credential::Basic(Basic {
            username: "ann".into(),
            password: SECRET.into(),
        }),
        Credential::Bearer(Bearer {
            token: SECRET.into(),
            fetch: None,
        }),
        Credential::Bearer(Bearer {
            token: String::new(),
            fetch: Some(fetch),
        }),
        Credential::ApiKey(ApiKey {
            value: SECRET.into(),
            ..ApiKey::default()
        }),
        Credential::OAuth2(Box::new(OAuth2 {
            grant: Grant::Password,
            token_url: "https://id.test/token".into(),
            client_id: "app".into(),
            client_secret: SECRET.into(),
            username: "ann".into(),
            password: SECRET.into(),
            parameters: vec![("assertion".into(), SECRET.into())],
            ..OAuth2::default()
        })),
        Credential::WsSecurity(WsSecurity {
            username: "ann".into(),
            password: SECRET.into(),
            ..WsSecurity::default()
        }),
        Credential::Jwt(JwtBearer {
            key: SECRET.into(),
            ..JwtBearer::default()
        }),
        Credential::Asap(Asap {
            private_key: SECRET.into(),
            ..Asap::default()
        }),
    ]
}

fn file_of(credential: &Credential) -> Value {
    serde_json::to_value(Authentication::from(credential.clone())).unwrap()
}

/// Some services take the key in the query of the token URL: its values are
/// secrets, its names are not.
#[test]
fn the_values_in_a_token_urls_query_are_secrets() {
    let at = |url: &str| {
        let fetch = Fetch {
            url: url.into(),
            ..Fetch::default()
        };
        Credential::Bearer(Bearer {
            token: String::new(),
            fetch: Some(fetch),
        })
    };
    let old = at(&format!(
        "https://id.test/token?a={SECRET}&v={{{{ver}}}}&{SECRET}"
    ));
    assert!(old.has_secrets() && !format!("{old:?}").contains(SECRET));
    let mut shown = old.clone();
    shown.hide_secrets("");
    assert_eq!(shown, at("https://id.test/token?a=&v={{ver}}&"));
    assert!(!file_of(&shown).to_string().contains(SECRET));
    let mut back = shown.clone();
    assert!(back.would_lose(&old) && back.keep_secrets_of(&old));
    assert_eq!(back, old);
    for other in [
        "https://evil.test/token?a=&v={{ver}}&",
        "https://id.test/token?b=&v={{ver}}&",
    ] {
        let mut other = at(other);
        assert!(other.would_lose(&old) && !other.keep_secrets_of(&old));
        assert!(!format!("{other:?}").contains(SECRET));
    }
    let plain = at("https://id.test/token");
    assert!(!plain.has_secrets() && !plain.would_lose(&plain));
    let oauth = Credential::OAuth2(Box::new(OAuth2 {
        token_url: format!("https://id.test/token?key={SECRET}"),
        ..OAuth2::default()
    }));
    let mut shown = oauth.clone();
    shown.hide_secrets("***");
    assert!(!format!("{oauth:?}{shown:?}").contains(SECRET));
}

/// No secret is in `Debug` or in what is exported; a file without them
/// keeps those in force only when nothing else changes.
#[test]
fn secrets_are_hidden_and_kept_only_for_the_same_use() {
    for old in every_method() {
        assert!(!format!("{old:?}").contains(SECRET), "{old:?}");
        let mut exported = old.clone();
        exported.hide_secrets("");
        let file = file_of(&exported);
        assert!(!file.to_string().contains(SECRET), "{file}");
        let mut back = serde_json::from_value::<Authentication>(file)
            .unwrap()
            .method;
        assert!(!back.has_secrets() && back.would_lose(&old), "{old:?}");
        assert!(back.keep_secrets_of(&old), "{old:?}");
        assert_eq!(back, old);
        assert!(!back.would_lose(&old));
    }
    // Each of these would send the old secret somewhere else.
    let changed = |kind: &str, key: &str, value: Value| {
        let old = (every_method().into_iter())
            .find(|c| file_of(c)["authentication_type"] == kind && file_of(c).get(key).is_some())
            .unwrap();
        let mut new = old.clone();
        new.hide_secrets("");
        let mut file = file_of(&new);
        file[key] = value;
        let mut new = serde_json::from_value::<Authentication>(file)
            .unwrap()
            .method;
        assert!(new.would_lose(&old), "{kind}.{key}");
        assert!(!new.keep_secrets_of(&old), "{kind}.{key}");
        assert!(!new.has_secrets(), "{kind}.{key}");
    };
    changed("oauth2_password", "token_url", "https://evil.test/".into());
    changed(
        "oauth2_password",
        "client_authentication",
        "request_body".into(),
    );
    changed("bearer", "token_request_url", "https://evil.test/".into());
    changed("api_key", "name", "X-Other".into());
    changed("api_key", "location", "query".into());
    changed("basic", "username", "bob".into());
    changed("jwt", "payload", r#"{"admin": true}"#.into());
    changed("asap", "audience", "other".into());
}

/// Every action of Burp's own export is read, and written back as it was.
#[test]
fn burps_actions_go_through_unchanged() {
    let file: Value = serde_json::from_str(include_str!(
        "../../../../qa/burp-captures-2026-12-25/burp-2026.12.4/apply-authentication.json"
    ))
    .unwrap();
    let actions = file
        .pointer("/project_options/sessions/session_handling_rules/rules/0/actions")
        .and_then(Value::as_array)
        .unwrap();
    assert_eq!(actions.len(), 9);
    for action in actions {
        let read: Authentication = serde_json::from_value(action.clone()).unwrap();
        let mut written = serde_json::to_value(&read).unwrap();
        written["type"] = "authentication".into();
        written["enabled"] = true.into();
        assert_eq!(&written, action);
    }
}

#[test]
fn a_file_with_a_word_that_is_not_known_is_an_error() {
    for file in [
        serde_json::json!({"authentication_type": "kerberos"}),
        serde_json::json!({"authentication_type": "api_key", "location": "cookie"}),
        serde_json::json!({"authentication_type": "bearer", "token_source": "guessed"}),
        serde_json::json!({"authentication_type": "oauth2_password", "client_authentication": "mtls"}),
    ] {
        assert!(
            serde_json::from_value::<Authentication>(file.clone()).is_err(),
            "{file}"
        );
    }
}

#[test]
fn a_jwt_goes_into_the_query_or_behind_its_prefix() {
    let mut jwt = JwtBearer {
        key: SECRET.into(),
        prefix: String::new(),
        ..JwtBearer::default()
    };
    let raw = b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n";
    let sent = text(put(&Credential::Jwt(jwt.clone()), raw).unwrap());
    assert!(sent.contains("\r\nAuthorization: ey"), "{sent}");
    jwt.in_query = true;
    let sent = text(put(&Credential::Jwt(jwt), raw).unwrap());
    assert!(sent.starts_with("GET /a?token=ey"), "{sent}");
    assert!(!sent.contains("Authorization"), "{sent}");
}

#[test]
fn an_asap_token_names_who_asks_whom_and_has_an_id() {
    // A key made for this test.
    let shared = crate::net::Shared::in_memory();
    let (_, key) = shared.mitm.client_certificate("svc").unwrap();
    let asap = Asap {
        algorithm: "RS256".into(),
        private_key: key,
        key_id: "svc/1".into(),
        issuer: "svc".into(),
        audience: "api".into(),
        claims: r#"{"team": "red", "iss": "forged"}"#.into(),
        expiry_secs: 99_999,
        ..Asap::default()
    };
    let token = asap.token(1000, "id-1").unwrap();
    let json = |n: usize| -> Value {
        serde_json::from_slice(&B64.decode(token.split('.').nth(n).unwrap()).unwrap()).unwrap()
    };
    assert_eq!(json(0)["kid"], "svc/1");
    let expected = serde_json::json!({
        "iss": "svc", "sub": "svc", "aud": "api", "jti": "id-1",
        "iat": 1000, "exp": 4600, "team": "red"
    });
    assert_eq!(json(1), expected);
    let none = Asap::default().token(0, "x");
    assert_eq!(none, Err(AuthError::Missing("the private key")));
}

fn soap(security: &WsSecurity, body: &str) -> Option<String> {
    let raw = format!(
        "POST /s HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let sent = Credential::WsSecurity(security.clone())
        .put(raw.as_bytes(), &at(1_700_000_000), &no_token)
        .unwrap()?;
    let parts = util::parse_http(&sent);
    let body = String::from_utf8(sent[parts.head_len..].to_vec()).unwrap();
    let length = util::get_header(&parts.headers, "Content-Length").unwrap();
    assert_eq!(length, body.len().to_string());
    Some(body)
}

#[test]
fn a_username_token_goes_into_the_soap_header() {
    let mut security = WsSecurity {
        username: "ann & co".into(),
        password: "a<b".into(),
        ..WsSecurity::default()
    };
    // No header, an empty one, one with something in it, an old token.
    let rest = "<s:Body><x/></s:Body></s:Envelope>";
    let open = "<?xml version=\"1.0\"?>\n<s:Envelope xmlns:s=\"urn:s\">";
    let old = "<w:Security xmlns:w=\"urn:w\"><w:UsernameToken/></w:Security>";
    for (header, before, after) in [
        ("", "<s:Header>", "</s:Header>"),
        ("<s:Header/>", "<s:Header>", "</s:Header>"),
        (
            "<s:Header><a>1</a></s:Header>",
            "<s:Header>",
            "<a>1</a></s:Header>",
        ),
        (
            &format!("<s:Header>{old}<a/></s:Header>"),
            "<s:Header>",
            "<a/></s:Header>",
        ),
        (
            "<s:Header><w:Security/></s:Header>",
            "<s:Header>",
            "</s:Header>",
        ),
    ] {
        let sent = soap(&security, &format!("{open}{header}{rest}")).unwrap();
        assert!(
            sent.starts_with(&format!("{open}{before}<wsse:Security ")),
            "{sent}"
        );
        assert!(
            sent.ends_with(&format!("</wsse:Security>{after}{rest}")),
            "{sent}"
        );
        assert_eq!(sent.matches("Security>").count(), 1, "{sent}");
        assert!(sent.contains("<wsse:Username>ann &amp; co</wsse:Username>"));
        assert!(
            sent.contains("#PasswordText\">a&lt;b</wsse:Password>"),
            "{sent}"
        );
        assert!(!sent.contains("Timestamp"));
    }
    security.digest = true;
    security.timestamp = true;
    let sent = soap(&security, &format!("{open}{rest}")).unwrap();
    // Base64(SHA-1(nonce + created + password)), as the profile says.
    let created = "2023-11-14T22:13:20Z";
    let input = format!("nonce-1{created}a<b");
    let digest = util::b64_encode(&<sha1::Sha1 as sha1::Digest>::digest(input));
    assert!(
        sent.contains(&format!("#PasswordDigest\">{digest}</wsse:Password>")),
        "{sent}"
    );
    assert!(sent.contains(&util::b64_encode(b"nonce-1")), "{sent}");
    assert!(
        sent.contains(&format!(
            "<wsu:Created>{created}</wsu:Created><wsu:Expires>2023-11-14T22:18:20Z<"
        )),
        "{sent}"
    );
    // What is not SOAP has no place for it.
    for body in [
        "",
        "a=1",
        "{}",
        "<html></html>",
        "<s:Envelope>",
        "<a><Envelope/></a>",
    ] {
        assert_eq!(soap(&security, body), None, "{body}");
    }
    let chunked =
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n<Envelope><Body/></Envelope>";
    let credential = Credential::WsSecurity(security);
    assert_eq!(put(&credential, chunked), Err(AuthError::Framing));
}

#[test]
fn a_token_is_found_in_json_xml_a_header_or_the_whole_body() {
    let find = |path: &str, body: &str| {
        let fetch = Fetch {
            path: path.into(),
            ..Fetch::default()
        };
        let answer = oauth2::TokenAnswer {
            status: 200,
            headers: vec![("X-Token".into(), "from-header".into())],
            body: body.into(),
        };
        fetch.token_in(&answer).ok()
    };
    let json = r#"{"data": {"token": "t1", "list": [{"id": 7}]}, "a.b": "dotted", "n": null}"#;
    let some = |s: &str| Some(s.to_string());
    assert_eq!(find("data.token", json), some("t1"));
    assert_eq!(find("data.list.0.id", json), some("7"));
    assert_eq!(find("a.b", json), some("dotted"));
    assert_eq!(find("x-token", json), some("from-header"));
    for missing in ["data", "n", "data.other", "$..token"] {
        assert_eq!(find(missing, json), None, "{missing}");
    }
    let xml = r#"<?xml version="1.0"?><r xmlns:p="u"><p:a id="i&amp;1"><t>one</t></p:a><b><t> t&lt;<![CDATA[wo]]> </t></b></r>"#;
    assert_eq!(find("/r/b/t", xml), some("t<wo"));
    assert_eq!(find("//t", xml), some("one"));
    assert_eq!(find("//b//t/text()", xml), some("t<wo"));
    assert_eq!(find("/r/*/t", xml), some("one"));
    assert_eq!(find("//p:a/@id", xml), some("i&1"));
    for missing in ["/t", "/r/t", "//t[2]", "//c", "/", "//t/@no"] {
        assert_eq!(find(missing, xml), None, "{missing}");
    }
    assert_eq!(find("", " whole\n"), some("whole"));
    assert_eq!(find("", "two\nlines"), None);
    assert_eq!(find("", ""), None);
}
