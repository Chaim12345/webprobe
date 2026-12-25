//! Each scheme against the vectors its specification or vendor publishes.
//! The source of each is named at the test.

use time::OffsetDateTime;

use super::*;

fn fresh(unix: i64, nonce: &str) -> Fresh {
    Fresh {
        now: OffsetDateTime::from_unix_timestamp(unix).unwrap(),
        nonce: nonce.into(),
    }
}

fn text(raw: Vec<u8>) -> String {
    String::from_utf8(raw).unwrap()
}

/// The value of the request's Authorization header.
fn authorization(raw: &[u8]) -> String {
    Head::parse(raw).get("authorization").unwrap_or_default()
}

const HTTP: Target<'static> = Target {
    host: "unused.test",
    port: 80,
    https: false,
};

// ---------------------------------------------------------------- AWS

/// The AWS Signature Version 4 test suite (`aws-sig-v4-test-suite`, as
/// kept in awslabs/aws-c-auth, tests/aws-signing-test-suite/v4): the
/// cases that sign the Host and X-Amz-Date headers, which is what this
/// signer signs. Credentials, region, service and time are the suite's
/// `context.json`; each signature is the case's `header-signature.txt`.
#[test]
fn aws_sigv4_matches_the_aws_test_suite() {
    let cfg = AwsSigV4 {
        access_key: "AKIDEXAMPLE".into(),
        secret_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
        session_token: String::new(),
        region: "us-east-1".into(),
        service: "service".into(),
    };
    // 2015-08-30T12:36:00Z
    let now = OffsetDateTime::from_unix_timestamp(1_440_938_160).unwrap();
    for (case, request, signature) in [
        (
            "get-vanilla",
            "GET / HTTP/1.1\r\nHost:example.amazonaws.com\r\n\r\n",
            "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
        ),
        (
            "post-vanilla",
            "POST / HTTP/1.1\r\nHost:example.amazonaws.com\r\n\r\n",
            "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b",
        ),
        (
            "get-vanilla-query-order-key-case",
            "GET /?Param2=value2&Param1=value1 HTTP/1.1\r\nHost:example.amazonaws.com\r\n\r\n",
            "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500",
        ),
    ] {
        let signed = aws_sign(request.as_bytes(), &cfg, now);
        assert_eq!(
            authorization(&signed),
            format!(
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
                 SignedHeaders=host;x-amz-date, Signature={signature}"
            ),
            "{case}"
        );
    }
}

// -------------------------------------------------------------- OAuth 1

/// RFC 5849, section 1.2: the request for the photo, with the client and
/// token credentials of that section.
#[test]
fn oauth1_matches_rfc_5849_section_1_2() {
    let cfg = OAuth1 {
        consumer_key: "dpf43f3p2l4k3l03".into(),
        consumer_secret: "kd94hf93k423kf44".into(),
        token: "nnch734d00sl2jdk".into(),
        token_secret: "pfkkdhi9sl3r4s00".into(),
        realm: "Photos".into(),
        version: false,
        ..OAuth1::default()
    };
    let raw =
        b"GET /photos?file=vacation.jpg&size=original HTTP/1.1\r\nHost: photos.example.net\r\n\r\n";
    let signed = cfg.sign(raw, HTTP, &fresh(137_131_202, "chapoH")).unwrap();
    assert_eq!(
        authorization(&signed),
        "OAuth realm=\"Photos\", oauth_consumer_key=\"dpf43f3p2l4k3l03\", \
         oauth_token=\"nnch734d00sl2jdk\", oauth_signature_method=\"HMAC-SHA1\", \
         oauth_timestamp=\"137131202\", oauth_nonce=\"chapoH\", \
         oauth_signature=\"MdpQcU8iPSUjWoN%2FUDMsK2sui9I%3D\""
    );
    assert!(text(signed).starts_with("GET /photos?file=vacation.jpg&size=original HTTP/1.1\r\n"));
}

/// RFC 5849, sections 3.1 and 3.4.1: a query with encoded and repeated
/// names and a form body (client secret j49sk3j29djd, token secret
/// dh893hdasih9). The base string is the RFC's; the signature is the one
/// of its verified erratum 2550, since the RFC's own text has the
/// signature of the same request sent with GET.
#[test]
fn oauth1_matches_rfc_5849_section_3() {
    let cfg = OAuth1 {
        consumer_key: "9djdj82h48djs9d2".into(),
        consumer_secret: "j49sk3j29djd".into(),
        token: "kkk9d7dh3k39sjv7".into(),
        token_secret: "dh893hdasih9".into(),
        realm: "Example".into(),
        version: false,
        ..OAuth1::default()
    };
    let raw = b"POST /request?b5=%3D%253D&a3=a&c%40=&a2=r%20b HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nc2&a3=2+q";
    let at = fresh(137_131_201, "7d8f3e4a");
    let head = Head::parse(raw);
    let own = [
        ("oauth_consumer_key", "9djdj82h48djs9d2".to_string()),
        ("oauth_token", "kkk9d7dh3k39sjv7".to_string()),
        ("oauth_signature_method", "HMAC-SHA1".to_string()),
        ("oauth_timestamp", "137131201".to_string()),
        ("oauth_nonce", "7d8f3e4a".to_string()),
    ];
    // Section 3.4.1.1, its display line breaks taken out.
    assert_eq!(
        cfg.base_string_for_tests(&head, HTTP, &own),
        "POST&http%3A%2F%2Fexample.com%2Frequest&a2%3Dr%2520b%26a3%3D2%2520q\
         %26a3%3Da%26b5%3D%253D%25253D%26c%2540%3D%26c2%3D%26oauth_consumer_\
         key%3D9djdj82h48djs9d2%26oauth_nonce%3D7d8f3e4a%26oauth_signature_m\
         ethod%3DHMAC-SHA1%26oauth_timestamp%3D137131201%26oauth_token%3Dkkk\
         9d7dh3k39sjv7"
    );
    let signed = cfg.sign(raw, HTTP, &at).unwrap();
    assert!(
        authorization(&signed)
            .ends_with("oauth_signature=\"r6%2FTJjbCOr97%2F%2BUU0NsvSne7s5g%3D\""),
        "{}",
        authorization(&signed)
    );
    // The RFC's printed value is what the same request gives as a GET.
    let as_get = [b"GET".as_slice(), &raw[4..]].concat();
    let signed = cfg.sign(&as_get, HTTP, &at).unwrap();
    assert!(
        authorization(&signed).ends_with("oauth_signature=\"bYT5CMsGcbgUdFHObYMEfcx6bsw%3D\""),
        "{}",
        authorization(&signed)
    );
}

#[test]
fn oauth1_replaces_an_earlier_signature_and_can_sign_into_the_query() {
    let cfg = OAuth1 {
        consumer_key: "ck".into(),
        consumer_secret: "cs".into(),
        in_query: true,
        ..OAuth1::default()
    };
    let raw = b"GET /a?x=1&oauth_nonce=old&oauth_signature=old%3D&oauth_timestamp=1 HTTP/1.1\r\nHost: api.test\r\nAuthorization: OAuth oauth_signature=\"old\"\r\n\r\n";
    let once = text(cfg.sign(raw, HTTP, &fresh(100, "n1")).unwrap());
    assert!(!once.contains("old"), "{once}");
    assert!(!once.contains("Authorization:"), "{once}");
    assert_eq!(once.matches("oauth_signature=").count(), 1, "{once}");
    assert!(
        once.starts_with("GET /a?x=1&oauth_consumer_key=ck&"),
        "{once}"
    );
    // Signed again, it is the same request with a new nonce and signature.
    let twice = text(cfg.sign(once.as_bytes(), HTTP, &fresh(100, "n2")).unwrap());
    assert_eq!(twice.matches("oauth_signature=").count(), 1, "{twice}");
    assert!(
        twice.contains("oauth_nonce=n2") && !twice.contains("n1"),
        "{twice}"
    );
    // PLAINTEXT: the two secrets, and no RSA method without a key.
    let plain = OAuth1 {
        signature_method: "PLAINTEXT".into(),
        token_secret: "t&s".into(),
        ..cfg.clone()
    };
    let signed = text(plain.sign(raw, HTTP, &fresh(100, "n")).unwrap());
    assert!(signed.contains("oauth_signature=cs%26t%2526s"), "{signed}");
    let rsa = OAuth1 {
        signature_method: "RSA-SHA256".into(),
        ..cfg
    };
    let error = rsa.sign(raw, HTTP, &fresh(100, "n")).unwrap_err();
    assert!(error.0.contains("RSA-SHA256"), "{error}");
}

// ----------------------------------------------------------------- Hawk

fn hawk() -> Hawk {
    Hawk {
        id: "dh37fgj492je".into(),
        key: "werxhqb98rpaxn39848xrunpaw3489ruxnpa98w4rxn".into(),
        algorithm: "sha256".into(),
        payload_hash: false,
        ext: "some-app-ext-data".into(),
        ..Hawk::default()
    }
}

/// The Hawk documentation (mozilla/hawk, API.md, "Protocol Example").
#[test]
fn hawk_matches_the_protocol_example() {
    let raw = b"GET /resource/1?b=1&a=2 HTTP/1.1\r\nHost: example.com:8000\r\n\r\n";
    let signed = hawk().sign(raw, HTTP, &fresh(1_353_832_234, "j4h3g2"));
    assert_eq!(
        authorization(&signed),
        "Hawk id=\"dh37fgj492je\", ts=\"1353832234\", nonce=\"j4h3g2\", \
         ext=\"some-app-ext-data\", mac=\"6R4rV5iE+NPoym+WwjeHzjAGXUtLNIxmo1vpMofpLAE=\""
    );
}

/// The Hawk documentation (mozilla/hawk, API.md, "Payload Validation").
#[test]
fn hawk_matches_the_payload_validation_example() {
    let raw = b"POST /resource/1?b=1&a=2 HTTP/1.1\r\nHost: example.com:8000\r\nContent-Type: text/plain\r\n\r\nThank you for flying Hawk";
    let cfg = Hawk {
        payload_hash: true,
        ..hawk()
    };
    let signed = cfg.sign(raw, HTTP, &fresh(1_353_832_234, "j4h3g2"));
    assert_eq!(
        authorization(&signed),
        "Hawk id=\"dh37fgj492je\", ts=\"1353832234\", nonce=\"j4h3g2\", \
         hash=\"Yi9LfIIFRtBEPt74PVmbTF/xVAwPn7ub15ePICfgnuY=\", ext=\"some-app-ext-data\", \
         mac=\"aSe1DERmZuRl3pI36/9BdZmnErTw3sNzOOAUlfeKjVw=\""
    );
    // Without a Host header the target's address is signed, and a second
    // signing replaces the first.
    let bare = b"GET /resource/1?b=1&a=2 HTTP/1.1\r\n\r\n";
    let to = Target {
        host: "Example.com",
        port: 8000,
        https: false,
    };
    let once = hawk().sign(bare, to, &fresh(1_353_832_234, "j4h3g2"));
    assert!(authorization(&once).contains("6R4rV5iE+NPoym+WwjeHzjAGXUtLNIxmo1vpMofpLAE="));
    let twice = text(hawk().sign(&once, to, &fresh(1_353_832_235, "other")));
    assert_eq!(twice.matches("Authorization:").count(), 1, "{twice}");
    assert!(twice.contains("nonce=\"other\""), "{twice}");
}

// ------------------------------------------------------------- the rest

#[test]
fn each_request_gets_its_own_nonce_and_the_secrets_can_be_hidden() {
    let (a, b) = (Fresh::new(), Fresh::new());
    assert_ne!(a.nonce, b.nonce);
    assert_eq!(a.nonce.len(), 36);
    for key in Signing::KEYS {
        let mut cfg = Signing::of_key(key).unwrap();
        assert_eq!(cfg.key(), key);
        // Through the file form and back.
        let saved = serde_json::to_value(&cfg).unwrap();
        assert_eq!(saved["scheme"], key);
        assert_eq!(serde_json::from_value::<Signing>(saved).unwrap(), cfg);
        // Every secret filled in, then hidden.
        let mut filled = serde_json::to_value(&cfg).unwrap();
        for (name, value) in filled.as_object_mut().unwrap() {
            if value.is_string() && name != "scheme" {
                *value = serde_json::json!(format!("s3cr3t-{name}"));
            }
        }
        cfg = serde_json::from_value(filled).unwrap();
        assert!(!cfg.secrets().is_empty(), "{key}");
        let secrets: Vec<String> = cfg.secrets().iter().map(|s| s.to_string()).collect();
        cfg.hide_secrets("********");
        let shown = serde_json::to_string(&cfg).unwrap();
        for secret in secrets {
            assert!(!shown.contains(&secret), "{key}: {shown}");
        }
    }
    assert!(Signing::of_key("basic").is_none());
}

// ------------------------------------------------------------- EdgeGrid

const EDGE_HOST: &str = "akaa-baseurl-xxxxxxxxxxx-xxxxxxxxxxxxx.luna.akamaiapis.net";

fn edgegrid() -> EdgeGrid {
    EdgeGrid {
        client_token: "akab-client-token-xxx-xxxxxxxxxxxxxxxx".into(),
        client_secret: "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=".into(),
        access_token: "akab-access-token-xxx-xxxxxxxxxxxxxxxx".into(),
        headers_to_sign: vec!["X-Test1".into(), "X-Test2".into(), "X-Test3".into()],
        max_body: 2048,
    }
}

/// The signature EdgeGrid makes for `request` (its head without the Host
/// header, then its body) with the test data's time and nonce.
fn edge_signature(head: &str, body: &str) -> String {
    let raw = format!("{head}\r\nHost: {EDGE_HOST}\r\n\r\n{body}");
    let to = Target {
        host: EDGE_HOST,
        port: 443,
        https: true,
    };
    // 2014-03-21T19:34:21+0000
    let at = fresh(1_395_430_461, "nonce-xx-xxxx-xxxx-xxxx-xxxxxxxxxxxx");
    let value = authorization(&edgegrid().sign(raw.as_bytes(), to, &at));
    let prefix = "EG1-HMAC-SHA256 client_token=akab-client-token-xxx-xxxxxxxxxxxxxxxx;\
                  access_token=akab-access-token-xxx-xxxxxxxxxxxxxxxx;\
                  timestamp=20140321T19:34:21+0000;nonce=nonce-xx-xxxx-xxxx-xxxx-xxxxxxxxxxxx;\
                  signature=";
    value
        .strip_prefix(prefix)
        .unwrap_or_else(|| panic!("{value}"))
        .to_string()
}

/// The test data Akamai's client libraries share (`test_data.json` of
/// akamai/AkamaiOPEN-edgegrid-node: credentials, time, nonce, headers to
/// sign and `max_body` 2048 from its top; each case by its `testName`
/// with the signature of its `expectedAuthorization`).
#[test]
fn edgegrid_matches_akamais_test_data() {
    let big = "d".repeat(2048);
    let bigger = "d".repeat(3000);
    for (name, head, body, signature) in [
        (
            "simple GET",
            "GET / HTTP/1.1",
            "",
            "tL+y4hxyHxgWVD30X3pWnGKHcPzmrIF+LThiAOhMxYU=",
        ),
        (
            "GET with querystring",
            "GET /testapi/v1/t1?p1=1&p2=2 HTTP/1.1",
            "",
            "hKDH1UlnQySSHjvIcZpDMbQHihTQ0XyVAKZaApabdeA=",
        ),
        (
            "Post uses passed-max-body",
            "POST /testapi/v1/t3 HTTP/1.1",
            "datadatadatadatadatadatadatadata",
            "hXm4iCxtpN22m4cbZb4lVLW5rhX8Ca82vCFqXzSTPe4=",
        ),
        (
            "POST too large",
            "POST /testapi/v1/t3 HTTP/1.1",
            bigger.as_str(),
            "6Q6PiTipLae6n4GsSIDTCJ54bEbHUBp+4MUXrbQCBoY=",
        ),
        (
            "POST length equals max_body",
            "POST /testapi/v1/t3 HTTP/1.1",
            big.as_str(),
            "6Q6PiTipLae6n4GsSIDTCJ54bEbHUBp+4MUXrbQCBoY=",
        ),
        (
            "POST empty body",
            "POST /testapi/v1/t6 HTTP/1.1",
            "",
            "1gEDxeQGD5GovIkJJGcBaKnZ+VaPtrc4qBUHixjsPCQ=",
        ),
        (
            "Simple header signing with GET",
            "GET /testapi/v1/t4 HTTP/1.1\r\nX-Test1: test-simple-header",
            "",
            "8F9AybcRw+PLxnvT+H0JRkjROrrUgsxJTnRXMzqvcwY=",
        ),
        (
            "Header with leading and interior spaces",
            "GET /testapi/v1/t4 HTTP/1.1\r\nX-Test1:      first-thing      second-thing",
            "",
            "WtnneL539UadAAOJwnsXvPqT4Kt6z7HMgBEwAFpt3+c=",
        ),
        (
            "Headers out of order",
            "GET /testapi/v1/t4 HTTP/1.1\r\nX-Test2: t2\r\nX-Test1: t1\r\nX-Test3: t3",
            "",
            "Wus73Nx8jOYM+kkBFF2q8D1EATRIMr0WLWwpLBgkBqY=",
        ),
        (
            "Extra header",
            "GET /testapi/v1/t5 HTTP/1.1\r\nX-Test2: t2\r\nX-Test1: t1\r\nX-Test3: t3\r\nX-Extra: this won't be included",
            "",
            "Knd/jc0A5Ghhizjayr0AUUvl2MZjBpS3FDSzvtq4Ixc=",
        ),
        (
            "PUT test",
            "PUT /testapi/v1/t6 HTTP/1.1",
            "PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP",
            "GNBWEYSEWOLtu+7dD52da2C39aX/Jchpon3K/AmBqBU=",
        ),
    ] {
        assert_eq!(edge_signature(head, body), signature, "{name}");
    }
}

/// The Python library's own expected value (`jsontest_hash` in
/// akamai/AkamaiOPEN-edgegrid-python, test/testdata.json, for the request
/// of `test_json`): a POST with a query and a JSON body.
#[test]
fn edgegrid_matches_the_python_librarys_json_request() {
    assert_eq!(
        edge_signature(
            "POST /testapi/v1/t3?extended=true HTTP/1.1",
            "{\"key\": \"value\"}"
        ),
        "nONuDe50qGrPius4Rg4D2jfi/2zDZWAYRUG6RudJLNM="
    );
}
