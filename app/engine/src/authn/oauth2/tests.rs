use super::*;
use std::cell::RefCell;

fn client() -> OAuth2 {
    OAuth2 {
        grant: Grant::Password,
        token_url: "https://id.test:8443/oauth/token?tenant=1".into(),
        client_id: "app".into(),
        client_secret: "client&value".into(),
        username: "ann".into(),
        password: "a b".into(),
        scope: "read write".into(),
        ..OAuth2::default()
    }
}

fn ok(body: &str) -> Result<TokenAnswer, OAuthError> {
    Ok(TokenAnswer {
        status: 200,
        body: body.into(),
    })
}

fn refused() -> Result<TokenAnswer, OAuthError> {
    Ok(TokenAnswer {
        status: 400,
        body: br#"{"error": "invalid_grant", "error_description": "no such user"}"#.to_vec(),
    })
}

const PATIENT: Ask<'static> = Ask {
    refused: None,
    patient: true,
};

#[test]
fn a_client_is_named_in_a_header_or_in_the_body() {
    let mut cfg = client();
    let request = |cfg: &OAuth2| {
        let r = cfg.request(cfg.grant_pairs().unwrap()).unwrap();
        assert_eq!((r.https, r.host.as_str(), r.port), (true, "id.test", 8443));
        String::from_utf8(r.raw).unwrap()
    };
    let sent = request(&cfg);
    let form = "grant_type=password&username=ann&password=a+b&scope=read+write";
    let form = form.replace('+', &util::encode_url_param(" "));
    assert!(
        sent.starts_with("POST /oauth/token?tenant=1 HTTP/1.1\r\nHost: id.test:8443\r\n"),
        "{sent}"
    );
    let basic = util::b64_encode(b"app:client%26value");
    assert!(
        sent.contains(&format!("\r\nAuthorization: Basic {basic}\r\n")),
        "{sent}"
    );
    assert!(sent.ends_with(&format!("\r\n\r\n{form}")), "{sent}");
    assert!(
        sent.contains(&format!("\r\nContent-Length: {}\r\n", form.len())),
        "{sent}"
    );
    cfg.client_in_body = true;
    let sent = request(&cfg);
    assert!(!sent.contains("Authorization"), "{sent}");
    assert!(
        sent.ends_with("&client_id=app&client_secret=client%26value"),
        "{sent}"
    );
}

#[test]
fn a_token_url_that_is_not_one_is_refused() {
    for url in [
        "id.test/token",
        "ftp://id.test/",
        "https://",
        "https://id.test/a b",
        "https://id.test/\r\nX: 1",
        "https://id.test:port/",
    ] {
        assert!(matches!(endpoint(url), Err(OAuthError::BadUrl)), "{url}");
    }
    let v6 = endpoint("http://[::1]:8080").unwrap();
    assert_eq!((v6.host.as_str(), v6.port), ("::1", 8080));
    assert_eq!(
        (v6.authority.as_str(), v6.target.as_str()),
        ("[::1]:8080", "/")
    );
}

/// Requests that need a token at the same moment cause one token request.
#[test]
fn requests_that_come_together_ask_once() {
    let (tokens, cfg) = (Tokens::default(), client());
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let go = std::sync::Barrier::new(8);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                go.wait();
                let got = tokens.access(&cfg, "", PATIENT, &|_| {
                    asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(100));
                    ok(r#"{"access_token": "one", "expires_in": 3600}"#)
                });
                assert_eq!(got.unwrap(), "one");
            });
        }
    });
    assert_eq!(asked.into_inner(), 1);
}

/// An endpoint that refuses is asked once a minute by a patient caller, so
/// that a scan with a wrong password does not lock the account; a send by
/// hand asks each time.
#[test]
fn a_refusal_is_held() {
    let (tokens, cfg) = (Tokens::default(), client());
    let asked = RefCell::new(0);
    let ask = |how| {
        tokens.access(&cfg, "", how, &|_| {
            *asked.borrow_mut() += 1;
            refused()
        })
    };
    let first = ask(PATIENT).unwrap_err();
    assert_eq!(
        first.to_string(),
        "the token endpoint answered 400: invalid_grant no such user"
    );
    for _ in 0..20 {
        assert!(matches!(ask(PATIENT), Err(OAuthError::Held(..))));
    }
    assert_eq!(*asked.borrow(), 1);
    assert_eq!(ask(Ask::default()), Err(first));
    assert_eq!(*asked.borrow(), 2);
    // Another password is another client.
    let other = OAuth2 {
        password: "right".into(),
        ..client()
    };
    let got = tokens.access(&other, "", PATIENT, &|_| ok(r#"{"access_token": "t"}"#));
    assert_eq!(got.unwrap(), "t");
}

/// The token a server refused is renewed with the refresh token, which may
/// be a new one each time; a dead refresh token means the grant again.
#[test]
fn a_refused_token_is_renewed_and_the_refresh_token_rotates() {
    let (tokens, cfg) = (Tokens::default(), client());
    let bodies = RefCell::new(Vec::new());
    let access = |refused: Option<&str>, answer: Result<TokenAnswer, OAuthError>| {
        let answers = RefCell::new(vec![ok(r#"{"access_token": "from the grant"}"#), answer]);
        let how = Ask {
            refused,
            patient: true,
        };
        tokens.access(&cfg, "", how, &|r| {
            let raw = String::from_utf8(r.raw.clone()).unwrap();
            let body = raw.rsplit("\r\n").next().unwrap().to_string();
            bodies.borrow_mut().push(body);
            answers.borrow_mut().pop().unwrap()
        })
    };
    let one = ok(r#"{"access_token": "1", "refresh_token": "r1", "expires_in": "3600"}"#);
    let two = ok(r#"{"access_token": "2", "refresh_token": "r2", "expires_in": 3600}"#);
    assert_eq!(access(None, one).unwrap(), "1");
    assert_eq!(access(Some("1"), two).unwrap(), "2");
    // Late: a request that still carried the first token gets the second.
    assert_eq!(access(Some("1"), refused()).unwrap(), "2");
    assert_eq!(bodies.borrow().len(), 2);
    assert_eq!(access(Some("2"), refused()).unwrap(), "from the grant");
    let bodies = bodies.borrow();
    assert!(bodies[0].starts_with("grant_type=password"));
    assert!(bodies[1].contains("refresh_token=r1"), "{}", bodies[1]);
    assert!(bodies[2].contains("refresh_token=r2"), "{}", bodies[2]);
    assert!(bodies[3].starts_with("grant_type=password"));
}

/// A token that lives for less than the renewal margin is still used.
#[test]
fn a_short_lived_token_is_not_asked_for_at_every_request() {
    let (tokens, cfg) = (Tokens::default(), client());
    let asked = RefCell::new(0);
    for _ in 0..3 {
        let got = tokens.access(&cfg, "", PATIENT, &|_| {
            *asked.borrow_mut() += 1;
            ok(r#"{"access_token": "short", "expires_in": 20}"#)
        });
        assert_eq!(got.unwrap(), "short");
    }
    assert_eq!(*asked.borrow(), 1);
}

#[test]
fn debug_shows_no_secret() {
    let shown = format!("{:?}", client());
    assert!(shown.contains("id.test") && !shown.contains("client&value"));
    assert!(!shown.contains("a b"), "{shown}");
}
