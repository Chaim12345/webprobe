use super::*;

const SECRET: &str = "secret-of-the-test";

fn no_token(_: &OAuth2) -> Result<String, OAuthError> {
    Err(OAuthError::SignIn)
}

fn put(credential: &Credential, raw: &[u8]) -> Result<Vec<u8>, AuthError> {
    credential.carried(1_700_000_000, &no_token)?.put(raw)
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
                in_query: false,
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
    let made: Vec<Credential> = vec![
        Credential::Basic(Basic {
            username: "ann".into(),
            password: SECRET.into(),
        }),
        Credential::Bearer(Bearer {
            token: SECRET.into(),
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
            refresh_token: SECRET.into(),
            ..OAuth2::default()
        })),
        Credential::Jwt(JwtBearer {
            key: SECRET.into(),
            ..JwtBearer::default()
        }),
    ];
    let keys: Vec<&str> = made.iter().map(Credential::key).collect();
    assert_eq!(keys, Credential::KEYS, "every method is here");
    made
}

/// No secret is in `Debug` or in what is exported; a file without them
/// keeps those in force only when nothing else changes.
#[test]
fn secrets_are_hidden_and_kept_only_for_the_same_use() {
    for old in every_method() {
        assert!(!format!("{old:?}").contains(SECRET), "{old:?}");
        let mut exported = old.clone();
        exported.hide_secrets("");
        let file = serde_json::to_string(&exported).unwrap();
        assert!(!file.contains(SECRET), "{file}");
        let mut back: Credential = serde_json::from_str(&file).unwrap();
        assert!(!back.has_secrets() && back.would_lose(&old));
        assert!(back.keep_secrets_of(&old));
        assert_eq!(back, old);
        assert!(!back.would_lose(&old));
    }
    // Each of these would send the old secret somewhere else.
    let changed = |of: &str, key: &str, value: Value| {
        let old = every_method().into_iter().find(|c| c.key() == of).unwrap();
        let mut new = old.clone();
        new.hide_secrets("");
        let mut file = serde_json::to_value(&new).unwrap();
        file[key] = value;
        let mut new: Credential = serde_json::from_value(file).unwrap();
        assert!(new.would_lose(&old), "{of}.{key}");
        assert!(!new.keep_secrets_of(&old), "{of}.{key}");
        assert!(!new.has_secrets(), "{of}.{key}");
    };
    changed("oauth2", "token_url", "https://evil.test/token".into());
    changed("oauth2", "client_in_body", true.into());
    changed("oauth2", "grant", "refresh_token".into());
    changed("api_key", "name", "X-Other".into());
    changed("api_key", "in_query", true.into());
    changed("basic", "username", "bob".into());
    changed("jwt", "claims", r#"{"admin": true}"#.into());
}
