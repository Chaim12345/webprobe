use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread::JoinHandle;
use std::time::Duration;

use time::OffsetDateTime;
use webprobe_support::digest_auth::{Challenge, verifies};

use super::auth::{aws_sign, hmac_sign};
use super::{
    Auth, AwsSigV4, CancelToken, Collection, Grant, HmacAuth, Item, OAuth2, Prepared,
    ProjectApiClient, SavedRequest, access_token, cached_token, export_postman,
    export_without_secrets, import_postman, prepare, send, send_with, start_sign_in,
};
use crate::api_workbench::Vars;
use crate::net::Shared;

const SIGNING_VALUE: &str = "test-signing-value";

fn at() -> OffsetDateTime {
    // 2015-08-30T12:36:00Z
    OffsetDateTime::from_unix_timestamp(1_440_938_160).unwrap()
}

fn aws(region: &str, service: &str, session_token: &str) -> AwsSigV4 {
    AwsSigV4 {
        access_key: "test-access-id".into(),
        secret_key: SIGNING_VALUE.into(),
        session_token: session_token.into(),
        region: region.into(),
        service: service.into(),
    }
}

#[test]
fn aws_signature_version_4_matches_vectors_computed_from_the_algorithm() {
    let raw = b"GET /a%20b/c?b=x%20y&A=2 HTTP/1.1\r\nHost: api.test\r\n\r\n";
    let signed =
        String::from_utf8(aws_sign(raw, &aws("us-east-1", "execute-api", ""), at())).unwrap();
    assert!(
        signed.starts_with("GET /a%20b/c?b=x%20y&A=2 HTTP/1.1\r\n"),
        "{signed}"
    );
    assert!(
        signed.contains("X-Amz-Date: 20150830T123600Z\r\n"),
        "{signed}"
    );
    let wanted = "Authorization: AWS4-HMAC-SHA256 Credential=test-access-id/20150830/us-east-1/execute-api/aws4_request, \
SignedHeaders=host;x-amz-date, Signature=ecccb783a54964367b379b10cbe31e36e43fa0bf1f0a1cdb3b8891972c374892\r\n";
    assert!(signed.contains(wanted), "{signed}");

    let raw = b"PUT /bucket/a%20b HTTP/1.1\r\nHost: s3.test\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
    let signed = String::from_utf8(aws_sign(
        raw,
        &aws("eu-west-1", "s3", "session-value"),
        at(),
    ))
    .unwrap();
    assert!(
        signed.contains("X-Amz-Security-Token: session-value\r\n"),
        "{signed}"
    );
    assert!(
        signed.contains("SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature=9a9264252a06c9e296c78a4041b6298dacd9fbcdedf2bbb1f0d033142987449d\r\n"),
        "{signed}"
    );
    assert!(signed.ends_with("\r\n\r\nhello"));
}

#[test]
fn hmac_signs_the_message_the_template_describes() {
    let raw = b"POST /v1/x?q=1 HTTP/1.1\r\nHost: api.test\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
    let cfg = HmacAuth {
        key: SIGNING_VALUE.into(),
        ..HmacAuth::default()
    };
    let signed = String::from_utf8(hmac_sign(raw, &cfg, 1_700_000_000)).unwrap();
    assert!(signed.contains("X-Timestamp: 1700000000\r\n"), "{signed}");
    assert!(
        signed.contains("Authorization: HMAC 35cbd5fe5a6cfd51bcdfe614611c724d164ab708d8b9fb0e91cd337f2557663e\r\n"),
        "{signed}"
    );
    let cfg = HmacAuth {
        algorithm: "SHA1".into(),
        header: "X-Signature".into(),
        prefix: String::new(),
        // A brace that names nothing stays, and a filled-in value is not filled again.
        message: "{method} {path}".into(),
        base64: true,
        timestamp_header: String::new(),
        ..cfg
    };
    let raw = b"POST {path} HTTP/1.1\r\nHost: api.test\r\n\r\n";
    let signed = String::from_utf8(hmac_sign(raw, &cfg, 0)).unwrap();
    assert!(
        signed.contains("X-Signature: ZJN+i2YNOB3KIxcOQA4oHEb6Fmc=\r\n"),
        "{signed}"
    );
    assert!(!signed.contains("X-Timestamp"), "{signed}");
}

#[test]
fn a_saved_request_is_signed_when_it_is_built() {
    let r = SavedRequest {
        method: "GET".into(),
        url: "https://api.test/items".into(),
        auth: Auth::AwsSigV4(Box::new(aws("{{region}}", "execute-api", ""))),
        ..SavedRequest::default()
    };
    let mut vars = Vars::default();
    vars.set("region", "us-east-1");
    let raw = String::from_utf8(r.to_raw(&vars).unwrap()).unwrap();
    assert!(raw.contains("/us-east-1/execute-api/aws4_request"), "{raw}");
}

#[test]
fn the_new_kinds_go_through_a_postman_document() {
    let doc = serde_json::json!({
        "info": {"name": "c"},
        "item": [
            {"name": "d", "request": {"method": "GET", "url": "https://api.test/d",
                "auth": {"type": "digest", "digest": [
                    {"key": "username", "value": "u"}, {"key": "password", "value": "{{pw}}"}]}}},
            {"name": "extra", "request": {"method": "GET", "url": "https://api.test/e",
                "auth": {"type": "digest", "digest": [
                    {"key": "username", "value": "u"}, {"key": "nonceCount", "value": "1"}]}}},
        ]
    });
    let c = import_postman(&doc.to_string()).unwrap();
    let auths: Vec<&Auth> = c
        .items
        .iter()
        .filter_map(|i| match i {
            super::Item::Request(r) => Some(&r.auth),
            super::Item::Folder(_) => None,
        })
        .collect();
    assert!(matches!(auths[0], Auth::Digest { .. }));
    // A field the model has no room for keeps the auth as Postman wrote it.
    assert!(matches!(auths[1], Auth::Other { .. }));
    let again = import_postman(&export_postman(&c).to_string()).unwrap();
    assert_eq!(again.items, c.items);
}

/// #2025: OAuth 1.0a, Hawk and EdgeGrid as auth kinds: read from Postman's
/// form and written back, signed when the request is built with a new
/// nonce each time, their secrets resolved from variables and hidden.
#[test]
fn the_signature_kinds_are_read_signed_and_hidden() {
    let field = |k: &str, v: &str| serde_json::json!({"key": k, "value": v});
    let doc = serde_json::json!({
        "info": {"name": "c"},
        "item": [
            {"name": "o", "request": {"method": "POST", "url": "https://api.test/o?a=1",
                "auth": {"type": "oauth1", "oauth1": [
                    field("consumerKey", "ck"), field("consumerSecret", "{{cs}}"),
                    field("token", "tk"), field("tokenSecret", "literal-token-value"),
                    field("signatureMethod", "HMAC-SHA256"), field("version", "1.0"),
                    field("addParamsToHeader", "true")]}}},
            {"name": "h", "request": {"method": "GET", "url": "https://api.test:8443/h",
                "auth": {"type": "hawk", "hawk": [
                    field("authId", "dh37"), field("authKey", "literal-hawk-value"),
                    field("algorithm", "sha256"), field("includePayloadHash", "true")]}}},
            {"name": "e", "request": {"method": "GET", "url": "https://akab.test/e",
                "auth": {"type": "edgegrid", "edgegrid": [
                    field("accessToken", "akab-a"), field("clientToken", "akab-c"),
                    field("clientSecret", "literal-edge-value"),
                    field("headersToSign", "X-A, X-B")]}}},
            // A value Postman fixes that the model has no room for.
            {"name": "fixed", "request": {"method": "GET", "url": "https://api.test/f",
                "auth": {"type": "hawk", "hawk": [
                    field("authId", "dh37"), field("authKey", "literal-hawk-value"),
                    field("nonce", "always-this")]}}},
        ]
    });
    let c = import_postman(&doc.to_string()).unwrap();
    let requests: Vec<&SavedRequest> = (c.items.iter())
        .filter_map(|i| match i {
            super::Item::Request(r) => Some(&**r),
            super::Item::Folder(_) => None,
        })
        .collect();
    let Auth::OAuth1(oauth) = &requests[0].auth else {
        panic!("{:?}", requests[0].auth)
    };
    assert_eq!(oauth.signature_method, "HMAC-SHA256");
    assert!(oauth.version && !oauth.in_query);
    assert!(matches!(&requests[1].auth, Auth::Hawk(h) if h.payload_hash));
    assert!(matches!(&requests[2].auth, Auth::EdgeGrid(e) if e.headers_to_sign == ["X-A", "X-B"]));
    // Kept as Postman wrote it, and still signed, with a nonce of its own.
    assert!(matches!(requests[3].auth, Auth::Other { .. }));
    let again = import_postman(&export_postman(&c).to_string()).unwrap();
    assert_eq!(again.items, c.items);

    let mut vars = Vars::default();
    vars.set("cs", "consumer-value");
    let build = |r: &SavedRequest| String::from_utf8(r.to_raw(&vars).unwrap()).unwrap();
    let signed = build(requests[0]);
    assert!(
        signed.contains("Authorization: OAuth oauth_consumer_key=\"ck\""),
        "{signed}"
    );
    assert!(
        signed.contains("oauth_signature_method=\"HMAC-SHA256\""),
        "{signed}"
    );
    assert_ne!(signed, build(requests[0]), "a new nonce each time");
    // What was sent is what a server with the resolved secret expects.
    let head = crate::signing::Head::parse(signed.as_bytes());
    let auth = head.get("authorization").unwrap();
    let value = |name: &str| {
        let at = auth.find(&format!("{name}=\"")).unwrap() + name.len() + 2;
        auth[at..].split('"').next().unwrap().to_string()
    };
    let expected = crate::signing::OAuth1 {
        consumer_secret: "consumer-value".into(),
        ..(**oauth).clone()
    };
    let fresh = crate::signing::Fresh {
        now: OffsetDateTime::from_unix_timestamp(value("oauth_timestamp").parse().unwrap())
            .unwrap(),
        nonce: value("oauth_nonce"),
    };
    let to = crate::signing::Target {
        host: "api.test",
        port: 443,
        https: true,
    };
    assert_eq!(
        String::from_utf8(expected.sign(signed.as_bytes(), to, &fresh).unwrap()).unwrap(),
        signed
    );
    let hawk = build(requests[1]);
    assert!(hawk.contains("Authorization: Hawk id=\"dh37\""), "{hawk}");
    assert!(hawk.contains("hash=\""), "{hawk}");
    let edge = build(requests[2]);
    assert!(
        edge.contains("Authorization: EG1-HMAC-SHA256 client_token=akab-c;access_token=akab-a;"),
        "{edge}"
    );
    let fixed = build(requests[3]);
    assert!(fixed.contains("Authorization: Hawk id=\"dh37\"") && !fixed.contains("always-this"));

    // An export without secrets has none of the literal ones; the variable
    // reference stays.
    let hidden = export_without_secrets(&super::ProjectApiClient::default(), &c).to_string();
    for secret in [
        "literal-token-value",
        "literal-hawk-value",
        "literal-edge-value",
    ] {
        assert!(!hidden.contains(secret), "{secret} in {hidden}");
    }
    assert!(hidden.contains("{{cs}}"), "{hidden}");
}

/// #2130: the query of the token and the authorization URL may have a key.
/// What only says which version or tenant is meant stays.
#[test]
fn an_export_has_no_secret_of_a_token_url() {
    use super::{Collection, SavedRequest, export_note};
    const KEY: &str = "made-up-value";
    let oauth = |token: String, auth: String| {
        Auth::OAuth2(Box::new(OAuth2 {
            token_url: token,
            auth_url: auth,
            ..OAuth2::default()
        }))
    };
    let mut c = Collection {
        auth: oauth(
            format!("https://id.test/token?client_secret={KEY}&API-Version=2&k={{{{key}}}}"),
            format!("https://id.test/authorize?tenant=acme&code={KEY}"),
        ),
        ..Collection::default()
    };
    // A kind kept as Postman wrote it.
    let postman = |url: &str| Auth::Other {
        postman: serde_json::json!({"type": "oauth2", "oauth2": [
            {"key": "accessTokenUrl", "value": url}, {"key": "tokenName", "value": "mine"}]}),
    };
    c.items.push(super::Item::Request(Box::new(SavedRequest {
        auth: postman(&format!("https://other.test/token?{KEY}")),
        ..SavedRequest::default()
    })));
    let doc = export_without_secrets(&ProjectApiClient::default(), &c).to_string();
    assert!(!doc.contains(KEY), "{doc}");
    for kept in [
        "https://id.test/token?client_secret=&API-Version=2&k={{key}}",
        "https://id.test/authorize?tenant=acme&code=",
        "https://other.test/token?",
        "mine",
    ] {
        assert!(doc.contains(kept), "{kept} in {doc}");
    }
    assert!(export_note(&c).is_some_and(|note| note.contains("token or authorization URL")));
    c.items.clear();
    c.auth = oauth("https://id.test/token?version=2".into(), String::new());
    assert_eq!(export_note(&c), None);
}

#[test]
fn literal_secrets_are_hidden_and_references_stay() {
    let mut auth = Auth::AwsSigV4(Box::new(AwsSigV4 {
        session_token: "{{session}}".into(),
        ..aws("us-east-1", "s3", "")
    }));
    auth.hide_secrets("********");
    let Auth::AwsSigV4(c) = auth else {
        unreachable!()
    };
    assert_eq!(c.secret_key, "********");
    assert_eq!(c.access_key, "********");
    assert_eq!(c.session_token, "{{session}}");

    let mut kept = Auth::Other {
        postman: serde_json::json!({"type": "oauth2", "oauth2": [
            {"key": "accessToken", "value": "literal-value"}]}),
    };
    kept.hide_secrets("");
    assert!(!format!("{kept:?}").contains("literal-value"));
}

/// A server that gives these answers to one connection each and hands back
/// what it was sent.
fn serve(answers: Vec<String>) -> (u16, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        answers
            .into_iter()
            .map(|answer| {
                let (mut s, _) = listener.accept().unwrap();
                let mut got = Vec::new();
                let mut buf = [0u8; 2048];
                loop {
                    let text = String::from_utf8_lossy(&got).into_owned();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let length = head
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        if body.len() >= length {
                            break;
                        }
                    }
                    let n = s.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                s.write_all(answer.as_bytes()).unwrap();
                String::from_utf8_lossy(&got).into_owned()
            })
            .collect()
    });
    (port, handle)
}

fn answer(status: &str, header: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\n{header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn built(url: String, auth: Auth) -> Prepared {
    let r = SavedRequest {
        method: "GET".into(),
        url,
        auth,
        ..SavedRequest::default()
    };
    prepare(&r, &Auth::None, &Vars::default(), &|_| Ok(Vec::new())).unwrap()
}

#[test]
fn a_digest_challenge_is_answered_on_the_send() {
    let challenge = "Digest realm=\"r\", qop=\"auth\", nonce=\"n1\"";
    let (port, server) = serve(vec![
        answer(
            "401 Unauthorized",
            &format!("WWW-Authenticate: {challenge}\r\n"),
            "",
        ),
        answer("200 OK", "", "in"),
    ]);
    let auth = Auth::Digest {
        username: "u".into(),
        password: SIGNING_VALUE.into(),
    };
    let p = built(format!("http://127.0.0.1:{port}/d?x=1"), auth);
    let (up, _) = send(&Shared::in_memory(), &p);
    assert!(up.resp.is_some_and(|r| r.starts_with(b"HTTP/1.1 200")));
    let heads = server.join().unwrap();
    assert!(!heads[0].contains("Authorization"), "{}", heads[0]);
    let sent = heads[1]
        .lines()
        .find_map(|l| l.strip_prefix("Authorization: "))
        .unwrap();
    let challenge = Challenge::parse(challenge).unwrap();
    assert!(
        verifies(sent, &challenge, "u", SIGNING_VALUE, "GET"),
        "{sent}"
    );
}

#[test]
fn an_oauth_token_is_fetched_once_and_never_exported() {
    let json = "{\"access_token\":\"held-value\",\"expires_in\":3600}";
    let (port, server) = serve(vec![
        answer("200 OK", "Content-Type: application/json\r\n", json),
        answer("200 OK", "", "one"),
        answer("200 OK", "", "two"),
    ]);
    let auth = Auth::OAuth2(Box::new(OAuth2 {
        token_url: format!("http://127.0.0.1:{port}/token"),
        client_id: "app".into(),
        client_secret: SIGNING_VALUE.into(),
        ..OAuth2::default()
    }));
    let shared = Shared::in_memory();
    let p = built(format!("http://127.0.0.1:{port}/a"), auth.clone());

    // A refused token request sends nothing at all.
    let (up, _) = send_with(&shared, &p, &|_| Some("out of scope".into()));
    assert!(up.resp.is_none());
    assert!(up.error.unwrap().contains("out of scope"));

    send(&shared, &p);
    send(&shared, &p);
    let heads = server.join().unwrap();
    assert!(heads[0].starts_with("POST /token "), "{}", heads[0]);
    assert!(
        heads[0].contains("grant_type=client_credentials"),
        "{}",
        heads[0]
    );
    for head in &heads[1..] {
        assert!(
            head.contains("Authorization: Bearer held-value\r\n"),
            "{head}"
        );
    }

    let c = Collection {
        auth,
        items: vec![Item::Request(Box::default())],
        ..Collection::default()
    };
    let doc = export_without_secrets(&ProjectApiClient::default(), &c).to_string();
    assert!(
        !doc.contains(SIGNING_VALUE) && !doc.contains("held-value"),
        "{doc}"
    );
    assert!(doc.contains("accessTokenUrl"), "{doc}");
}

#[test]
fn an_expired_token_is_refreshed_and_the_password_grant_is_a_form() {
    let first = "{\"access_token\":\"old-value\",\"expires_in\":0,\"refresh_token\":\"again\"}";
    let second = "{\"access_token\":\"new-value\"}";
    let (port, server) = serve(vec![
        answer("200 OK", "", first),
        answer("200 OK", "", second),
    ]);
    let cfg = OAuth2 {
        grant: Grant::Password,
        token_url: format!("http://127.0.0.1:{port}/token"),
        client_id: "app".into(),
        username: "tester".into(),
        password: SIGNING_VALUE.into(),
        ..OAuth2::default()
    };
    let shared = Shared::in_memory();
    let allow = |_: &Prepared| None;
    let one = access_token(&shared, &cfg, "env", None, &allow).unwrap();
    let two = access_token(&shared, &cfg, "env", None, &allow).unwrap();
    assert_eq!((one.as_str(), two.as_str()), ("old-value", "new-value"));
    let heads = server.join().unwrap();
    assert!(
        heads[0].contains("grant_type=password&username=tester"),
        "{}",
        heads[0]
    );
    assert!(
        heads[1].contains("grant_type=refresh_token&refresh_token=again"),
        "{}",
        heads[1]
    );
    // Another environment does not share it.
    assert!(cached_token(&shared, &cfg, "env").is_some());
    assert!(cached_token(&shared, &cfg, "other").is_none());
}

#[test]
fn the_authorization_code_comes_back_on_the_loopback_and_is_exchanged() {
    let json = "{\"access_token\":\"code-value\"}";
    let (port, server) = serve(vec![answer("200 OK", "", json)]);
    let cfg = OAuth2 {
        grant: Grant::AuthorizationCode,
        auth_url: "https://id.test/authorize".into(),
        token_url: format!("http://127.0.0.1:{port}/token"),
        client_id: "app".into(),
        ..OAuth2::default()
    };
    let sign_in = start_sign_in(&cfg, "").unwrap();
    let value = |name: &str| {
        let after = sign_in.url.split_once(&format!("{name}=")).unwrap().1;
        webprobe_support::util::url_decode(after.split('&').next().unwrap())
    };
    let (redirect, state) = (value("redirect_uri"), value("state"));
    let authority = redirect
        .strip_prefix("http://")
        .and_then(|r| r.split_once('/'))
        .unwrap()
        .0
        .to_string();
    // The browser: it connects and asks before the listener is waited on.
    let mut browser = std::net::TcpStream::connect(&authority).unwrap();
    write!(
        browser,
        "GET /callback?code=abc&state={state} HTTP/1.1\r\n\r\n"
    )
    .unwrap();
    let code = sign_in
        .wait(&CancelToken::new(), Duration::from_secs(10))
        .unwrap();
    assert_eq!(code, "abc");
    let shared = Shared::in_memory();
    sign_in.finish(&shared, &code, &|_| None).unwrap();
    assert_eq!(
        cached_token(&shared, &cfg, "").as_deref(),
        Some("code-value")
    );
    let heads = server.join().unwrap();
    assert!(
        heads[0].contains("grant_type=authorization_code&code=abc"),
        "{}",
        heads[0]
    );
    assert!(heads[0].contains("code_verifier="), "{}", heads[0]);
}

#[test]
fn a_graphql_request_names_its_operation_and_keeps_it_through_postman() {
    let r = SavedRequest {
        method: "POST".into(),
        url: "https://api.test/graphql".into(),
        body: super::Body::GraphQl {
            query: "query a { a } query b { b }".into(),
            variables: String::new(),
            operation_name: "b".into(),
        },
        ..SavedRequest::default()
    };
    let raw = String::from_utf8(r.to_raw(&Vars::default()).unwrap()).unwrap();
    assert!(raw.contains("\"operationName\":\"b\""), "{raw}");
    let c = Collection {
        items: vec![Item::Request(Box::new(r.clone()))],
        ..Collection::default()
    };
    let again = import_postman(&export_postman(&c).to_string()).unwrap();
    let Item::Request(kept) = &again.items[0] else {
        panic!("a request")
    };
    assert_eq!(kept.body, r.body);
}
