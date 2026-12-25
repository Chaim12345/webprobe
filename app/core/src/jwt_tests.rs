//! R-09: JWT parsing, attack variants, HMAC, the passive checks and the
//! active check against in-process responders.
//!
//! Independent oracles: the HMAC vectors are RFC 4231 (checked once with
//! Python's hmac module and pasted as constants), the HS256 token is the
//! jwt.io example, signatures in test fixtures come from `ring`.

use base64::Engine;

use crate::jwt::{self, Jwt};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

fn b64(bytes: impl AsRef<[u8]>) -> String {
    B64.encode(bytes)
}

fn unb64(s: &str) -> Vec<u8> {
    B64.decode(s).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// A compact JWS signed with `ring` (independent of the code under test).
fn sign_hs(alg: &str, key: &[u8], payload: &str) -> String {
    let algo = match alg {
        "HS256" => ring::hmac::HMAC_SHA256,
        "HS384" => ring::hmac::HMAC_SHA384,
        "HS512" => ring::hmac::HMAC_SHA512,
        _ => panic!("alg"),
    };
    let input = format!(
        "{}.{}",
        b64(format!("{{\"alg\":\"{alg}\",\"typ\":\"JWT\"}}")),
        b64(payload)
    );
    let sig = ring::hmac::sign(&ring::hmac::Key::new(algo, key), input.as_bytes());
    format!("{input}.{}", b64(sig.as_ref()))
}

const JWT_IO: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

// ------------------------------------------------------------------ parse

#[test]
fn parse_reads_the_jwt_io_example() {
    let t = Jwt::parse(JWT_IO).expect("the jwt.io example parses");
    assert_eq!(t.alg(), "HS256");
    assert_eq!(t.header.get("typ").and_then(|v| v.as_str()), Some("JWT"));
    assert_eq!(t.signing_input(), JWT_IO.rsplit_once('.').unwrap().0);
    assert_eq!(
        String::from_utf8(t.payload()).unwrap(),
        r#"{"sub":"1234567890","name":"John Doe","iat":1516239022}"#
    );
    assert_eq!(t.raw, JWT_IO);
    // Surrounding whitespace is trimmed.
    assert_eq!(Jwt::parse(&format!("  {JWT_IO}\r\n")).unwrap().raw, JWT_IO);
}

#[test]
fn parse_applies_burps_recognition_rules() {
    // Must start with "e": the same header re-encoded behind a different
    // first character is not a token.
    assert!(Jwt::parse(&format!("A{JWT_IO}")).is_none());
    assert!(Jwt::parse(&format!("E{}", &JWT_IO[1..])).is_none());
    // Minimum length 23: "e30.e30." is {} . {} . "" plus n signature chars.
    let short = format!("e30.e30.{}", "A".repeat(14));
    let exact = format!("e30.e30.{}", "A".repeat(15));
    assert_eq!(short.len(), 22);
    assert_eq!(exact.len(), 23);
    assert!(Jwt::parse(&short).is_none(), "22 characters");
    assert!(Jwt::parse(&exact).is_some(), "23 characters");
    // Four parts are not a JWS.
    assert!(Jwt::parse(&format!("{JWT_IO}.AAAA")).is_none());
}

#[test]
fn parse_rejects_garbage_without_panicking() {
    let json_header = b64(r#"{"alg":"HS256"}"#);
    let cases: Vec<String> = vec![
        String::new(),
        "e".into(),
        ".".into(),
        "..".into(),
        "eyJ!!!.@@@.###_this_is_long_enough".into(),
        // two parts only
        format!("{json_header}.{}", b64("{}")),
        // bad base64 in each of the three parts
        format!("{json_header}.!!!.AAAA_padding_to_be_long"),
        format!("{json_header}.{}.!!!!", b64("{}")),
        format!("e!!!.{}.AAAAAAAAAAAAAAAAAAAAAAAA", b64("{}")),
        // header decodes but is not JSON ("x" encodes to a leading "e")
        format!(
            "{}.{}.AAAAAAAAAAAAAAAA",
            b64("xyz not json at all"),
            b64("{}")
        ),
        // header is JSON but not an object (starts with "e" only for an object, so use a long array token)
        format!("{}.{}.AAAAAAAAAAAAAAAA", b64("[1,2,3]"), b64("{}")),
        // empty header part
        format!(".{}.AAAAAAAAAAAAAAAAAAAAAAAAAAAA", b64("{}")),
        // non-ASCII input
        format!("e{}", "\u{e9}".repeat(30)),
        format!(
            "e{}.{}.\u{1F600}\u{1F600}\u{1F600}\u{1F600}\u{1F600}\u{1F600}",
            b64("{}"),
            b64("{}")
        ),
        "e\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0".into(),
    ];
    for c in &cases {
        let r = std::panic::catch_unwind(|| Jwt::parse(c));
        assert!(r.is_ok(), "parse panicked on {c:?}");
        // Cases whose header is not "e…" JSON must not parse; the long
        // array case starts with "W" so it is rejected by the prefix rule.
        assert!(r.unwrap().is_none(), "garbage accepted: {c:?}");
    }
}

#[test]
fn header_flags_for_private_jwk() {
    let with = |jwk: &str| {
        let h = b64(format!(r#"{{"alg":"HS256","jwk":{jwk}}}"#));
        Jwt::parse(&format!("{h}.{}.AAAAAAAAAAAAAAAAAAAAAAAA", b64("{}"))).unwrap()
    };
    assert!(with(r#"{"kty":"RSA","n":"x","e":"AQAB","d":"secret"}"#).jwk_has_private_key());
    assert!(with(r#"{"kty":"oct","k":"c2VjcmV0"}"#).jwk_has_private_key());
    assert!(!with(r#"{"kty":"RSA","n":"x","e":"AQAB"}"#).jwk_has_private_key());
    assert!(!Jwt::parse(JWT_IO).unwrap().jwk_has_private_key());
}

// ------------------------------------------------------------------ variants

#[test]
fn corrupt_signature_changes_only_the_signature() {
    let t = Jwt::parse(JWT_IO).unwrap();
    let c = jwt::corrupt_signature(&t);
    let (orig, new): (Vec<&str>, Vec<&str>) = (JWT_IO.split('.').collect(), c.split('.').collect());
    assert_eq!(new.len(), 3);
    assert_eq!(new[0], orig[0], "header untouched");
    assert_eq!(new[1], orig[1], "payload untouched");
    assert_eq!(new[2], "A".repeat(orig[2].len()), "as many A characters");
    assert_ne!(c, JWT_IO);
    assert!(Jwt::parse(&c).is_some(), "still a well-formed token");
}

#[test]
fn none_variants_are_three_unsigned_tokens() {
    let t = Jwt::parse(JWT_IO).unwrap();
    let v = jwt::none_variants(&t);
    assert_eq!(v.len(), 3);
    let algs: Vec<String> = v
        .iter()
        .map(|s| {
            assert!(s.ends_with('.'), "empty signature: {s}");
            let parts: Vec<&str> = s.split('.').collect();
            assert_eq!(parts.len(), 3);
            assert_eq!(
                parts[1],
                JWT_IO.split('.').nth(1).unwrap(),
                "payload untouched"
            );
            assert_eq!(parts[2], "");
            let h: serde_json::Value = serde_json::from_slice(&unb64(parts[0])).unwrap();
            assert_eq!(h["typ"], "JWT", "other header members kept");
            h["alg"].as_str().unwrap().to_string()
        })
        .collect();
    assert_eq!(algs, ["nonE", "None", "none"]);
}

#[test]
fn control_token_blanks_the_payload_to_the_same_length() {
    let t = Jwt::parse(JWT_IO).unwrap();
    let c = jwt::control_token(&t);
    let parts: Vec<&str> = c.split('.').collect();
    assert_eq!(parts[0], JWT_IO.split('.').next().unwrap());
    assert_eq!(
        parts[2],
        JWT_IO.split('.').nth(2).unwrap(),
        "signature unchanged"
    );
    let p = String::from_utf8(unb64(parts[1])).unwrap();
    assert_eq!(p.len(), t.payload().len());
    assert!(
        p.starts_with('{') && p.ends_with('}') && p[1..p.len() - 1].chars().all(|c| c == ' '),
        "{p:?}"
    );
    // Tiny payloads still give "{}"-shaped output and a parseable token.
    let tiny = format!(
        "{}.{}.{}",
        b64(r#"{"alg":"HS256"}"#),
        b64("1"),
        "AAAAAAAAAAAAAAAAAAAAAA"
    );
    let tiny = Jwt::parse(&tiny).unwrap();
    let c = jwt::control_token(&tiny);
    let p = String::from_utf8(unb64(c.split('.').nth(1).unwrap())).unwrap();
    assert_eq!(p, "{}");
}

#[test]
fn header_url_variant_sets_the_header_and_keeps_payload_and_signature() {
    let t = Jwt::parse(JWT_IO).unwrap();
    for name in ["jku", "x5u"] {
        let v = jwt::header_url_variant(&t, name, "https://abc.oast.test/");
        let parts: Vec<&str> = v.split('.').collect();
        let h: serde_json::Value = serde_json::from_slice(&unb64(parts[0])).unwrap();
        assert_eq!(h[name], "https://abc.oast.test/");
        assert_eq!(h["alg"], "HS256");
        assert_eq!(parts[1], JWT_IO.split('.').nth(1).unwrap());
        assert_eq!(parts[2], JWT_IO.split('.').nth(2).unwrap());
    }
}

/// DER of an RSAPublicKey (SEQUENCE { INTEGER n, INTEGER e }) built here,
/// so ring can verify against the key found in the token's own header.
fn rsa_public_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    fn len(l: usize) -> Vec<u8> {
        if l < 128 {
            vec![l as u8]
        } else if l < 256 {
            vec![0x81, l as u8]
        } else {
            vec![0x82, (l >> 8) as u8, l as u8]
        }
    }
    fn int(v: &[u8]) -> Vec<u8> {
        let mut v = v.to_vec();
        while v.len() > 1 && v[0] == 0 {
            v.remove(0);
        }
        if v[0] & 0x80 != 0 {
            v.insert(0, 0);
        }
        let mut o = vec![0x02];
        o.extend(len(v.len()));
        o.extend(v);
        o
    }
    let mut body = int(n);
    body.extend(int(e));
    let mut o = vec![0x30];
    o.extend(len(body.len()));
    o.extend(body);
    o
}

#[test]
fn jwk_variant_is_signed_with_the_key_in_its_own_header() {
    let t = Jwt::parse(JWT_IO).unwrap();
    let v = jwt::jwk_variant(&t).expect("the embedded RSA key loads in ring");
    let back = Jwt::parse(&v).expect("the variant is a well-formed token");
    assert_eq!(back.alg(), "RS256");
    let jwk = back
        .header
        .get("jwk")
        .and_then(|j| j.as_object())
        .expect("jwk in the header");
    assert!(
        jwk.get("n")
            .and_then(|n| n.as_str())
            .is_some_and(|n| !n.is_empty()),
        "jwk.n"
    );
    assert_eq!(jwk.get("e").and_then(|e| e.as_str()), Some("AQAB"));
    assert_eq!(jwk.get("kty").and_then(|e| e.as_str()), Some("RSA"));
    assert_eq!(
        back.header.get("kid").and_then(|k| k.as_str()),
        Some(jwt::JWK_KID),
        "kid set when the token had none"
    );
    assert_eq!(
        back.header.get("typ").and_then(|k| k.as_str()),
        Some("JWT"),
        "other header members kept"
    );
    assert_eq!(
        back.payload_b64,
        JWT_IO.split('.').nth(1).unwrap(),
        "payload untouched"
    );
    assert!(
        !back.jwk_has_private_key(),
        "only the public key is embedded"
    );

    let n = unb64(jwk["n"].as_str().unwrap());
    let e = unb64(jwk["e"].as_str().unwrap());
    let der = rsa_public_der(&n, &e);
    let pk =
        ring::signature::UnparsedPublicKey::new(&ring::signature::RSA_PKCS1_2048_8192_SHA256, der);
    pk.verify(back.signing_input().as_bytes(), &back.signature())
        .expect("signature verifies with the header's public key");
    // And a changed payload does not verify (the check is not vacuous).
    let tampered = format!("{}.{}", back.header_b64, b64("{}"));
    let der = rsa_public_der(&n, &e);
    let pk =
        ring::signature::UnparsedPublicKey::new(&ring::signature::RSA_PKCS1_2048_8192_SHA256, der);
    assert!(pk.verify(tampered.as_bytes(), &back.signature()).is_err());
}

#[test]
fn jwk_variant_keeps_an_existing_kid() {
    let h = b64(r#"{"alg":"HS256","kid":"mine"}"#);
    let t = Jwt::parse(&format!(
        "{h}.{}.AAAAAAAAAAAAAAAAAAAAAAAA",
        b64(r#"{"a":1}"#)
    ))
    .unwrap();
    let back = Jwt::parse(&jwt::jwk_variant(&t).unwrap()).unwrap();
    assert_eq!(
        back.header.get("kid").and_then(|k| k.as_str()),
        Some("mine")
    );
}

// ------------------------------------------------------------------ HMAC

#[test]
fn hmac_matches_rfc_4231_vectors() {
    // (key, data, SHA-256, SHA-384, SHA-512): RFC 4231 test cases 1, 2 and 6
    // (case 6: a 131-byte key, longer than both block sizes).
    type HmacCase = (
        Vec<u8>,
        &'static [u8],
        &'static str,
        &'static str,
        &'static str,
    );
    let cases: Vec<HmacCase> = vec![
        (
            vec![0x0b; 20],
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        ),
        (
            b"Jefe".to_vec(),
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        ),
        (
            vec![0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952",
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
        ),
    ];
    for (i, (key, data, h256, h384, h512)) in cases.iter().enumerate() {
        assert_eq!(
            jwt::hmac_for("HS256", key, data).unwrap(),
            hex(h256),
            "case {i} HS256"
        );
        assert_eq!(
            jwt::hmac_for("HS384", key, data).unwrap(),
            hex(h384),
            "case {i} HS384"
        );
        assert_eq!(
            jwt::hmac_for("HS512", key, data).unwrap(),
            hex(h512),
            "case {i} HS512"
        );
    }
}

#[test]
fn hmac_agrees_with_ring_around_the_block_sizes() {
    for key_len in [0usize, 1, 31, 32, 63, 64, 65, 100, 127, 128, 129, 200] {
        let key: Vec<u8> = (0..key_len).map(|i| (i * 7 + 3) as u8).collect();
        for data_len in [0usize, 1, 55, 56, 64, 111, 112, 128, 500] {
            let data: Vec<u8> = (0..data_len).map(|i| (i * 13 + 1) as u8).collect();
            for (alg, a) in [
                ("HS256", ring::hmac::HMAC_SHA256),
                ("HS384", ring::hmac::HMAC_SHA384),
                ("HS512", ring::hmac::HMAC_SHA512),
            ] {
                let want = ring::hmac::sign(&ring::hmac::Key::new(a, &key), &data);
                assert_eq!(
                    jwt::hmac_for(alg, &key, &data).unwrap(),
                    want.as_ref(),
                    "{alg} key {key_len} data {data_len}"
                );
            }
        }
    }
}

#[test]
fn hmac_for_only_knows_the_three_hs_algorithms() {
    for alg in ["", "none", "RS256", "HS1", "hs256", "HS256 ", "ES256"] {
        assert!(jwt::hmac_for(alg, b"k", b"d").is_none(), "{alg:?}");
    }
}

#[test]
fn jwt_io_example_verifies_against_its_published_secret() {
    let t = Jwt::parse(JWT_IO).unwrap();
    assert_eq!(
        t.signature(),
        unb64("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
    );
    assert_eq!(
        jwt::hmac_for(
            "HS256",
            b"your-256-bit-secret",
            t.signing_input().as_bytes()
        )
        .unwrap(),
        t.signature()
    );
    assert_eq!(
        jwt::weak_secret(&t, ["nope", "your-256-bit-secret"]),
        Some("your-256-bit-secret".to_string())
    );
    assert_eq!(jwt::weak_secret(&t, ["nope", "your-256-bit-secreT"]), None);
}

// ------------------------------------------------------------------ weak secret

#[test]
fn weak_secret_finds_the_signing_candidate() {
    let t = Jwt::parse(&sign_hs("HS256", b"secret", r#"{"user":"a"}"#)).unwrap();
    assert_eq!(
        jwt::weak_secret(&t, ["a", "secret"]),
        Some("secret".to_string())
    );
    assert_eq!(jwt::weak_secret(&t, ["a", "b"]), None);
    assert_eq!(jwt::weak_secret(&t, Vec::<&str>::new()), None);
    for alg in ["HS384", "HS512"] {
        let t = Jwt::parse(&sign_hs(alg, b"hunter2", r#"{"user":"a"}"#)).unwrap();
        assert_eq!(
            jwt::weak_secret(&t, ["x", "hunter2"]),
            Some("hunter2".to_string()),
            "{alg}"
        );
    }
    // Block-size edge: a secret longer than the block is hashed first.
    let long = "k".repeat(200);
    let t = Jwt::parse(&sign_hs("HS256", long.as_bytes(), r#"{"user":"a"}"#)).unwrap();
    assert_eq!(jwt::weak_secret(&t, [long.as_str()]), Some(long.clone()));
}

#[test]
fn weak_secret_empty_candidate_is_the_key_zero_byte() {
    let t = Jwt::parse(&sign_hs("HS256", &[0], r#"{"user":"a"}"#)).unwrap();
    assert_eq!(jwt::weak_secret(&t, ["a", ""]), Some(String::new()));
    // HMAC zero-pads the key, so the empty key and [0] sign identically.
    let t = Jwt::parse(&sign_hs("HS256", b"", r#"{"user":"a"}"#)).unwrap();
    assert_eq!(jwt::weak_secret(&t, [""]), Some(String::new()));
}

#[test]
fn weak_secret_ignores_non_hmac_algorithms() {
    // A token that claims RS256 but carries an HMAC signature made with "secret".
    let h = b64(r#"{"alg":"RS256"}"#);
    let input = format!("{h}.{}", b64("{}"));
    let sig = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"secret"),
        input.as_bytes(),
    );
    let t = Jwt::parse(&format!("{input}.{}", b64(sig.as_ref()))).unwrap();
    assert_eq!(jwt::weak_secret(&t, ["secret"]), None);
    for t in jwt::none_variants(&Jwt::parse(JWT_IO).unwrap()) {
        assert_eq!(
            jwt::weak_secret(&Jwt::parse(&t).unwrap(), ["", "secret"]),
            None
        );
    }
}

#[test]
fn secrets_list_loads_without_panicking() {
    let a = jwt::secrets();
    let b = jwt::secrets();
    assert!(std::ptr::eq(a, b), "read once");
}

// ------------------------------------------------------------------ token sources

fn tokens_of(raw: &str) -> Vec<String> {
    let parts = crate::util::parse_http(raw.as_bytes());
    jwt::tokens_in_request(&parts, raw.as_bytes())
        .into_iter()
        .map(|t| t.raw)
        .collect()
}

fn tok(n: u32) -> String {
    sign_hs("HS256", b"k", &format!("{{\"n\":{n}}}"))
}

#[test]
fn tokens_are_found_in_headers_cookies_query_and_form() {
    let (a, b, c, d, e) = (tok(1), tok(2), tok(3), tok(4), tok(5));
    let found = tokens_of(&format!(
        "GET /x HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer {a}\r\n\r\n"
    ));
    assert_eq!(found, std::slice::from_ref(&a), "Authorization: Bearer");
    let found = tokens_of(&format!(
        "GET /x HTTP/1.1\r\nHost: h\r\nAuthorization: {a}\r\n\r\n"
    ));
    assert_eq!(
        found,
        std::slice::from_ref(&a),
        "Authorization without the scheme"
    );
    let found = tokens_of(&format!(
        "GET /x HTTP/1.1\r\nHost: h\r\nCookie: theme=dark; session={b}; lang=en\r\n\r\n"
    ));
    assert_eq!(found, std::slice::from_ref(&b), "cookie");
    let found = tokens_of(&format!(
        "GET /x?lang=en&jwt={c}&z=1 HTTP/1.1\r\nHost: h\r\n\r\n"
    ));
    assert_eq!(found, std::slice::from_ref(&c), "query parameter");
    let body = format!("user=bob&t={d}");
    let found = tokens_of(&format!(
        "POST /x HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    ));
    assert_eq!(found, std::slice::from_ref(&d), "form body");
    let found = tokens_of(&format!(
        "GET /x?a={c} HTTP/1.1\r\nHost: h\r\nX-Custom: {e}\r\nCookie: s={b}\r\nAuthorization: Bearer {a}\r\n\r\n"
    ));
    assert_eq!(found.len(), 4);
    for t in [&a, &b, &c, &e] {
        assert!(found.contains(t));
    }
    // The same token twice is reported once.
    let found = tokens_of(&format!(
        "GET /x?a={a} HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer {a}\r\n\r\n"
    ));
    assert_eq!(found, [a]);
}

#[test]
fn tokens_are_url_decoded_in_parameter_values() {
    let a = tok(7);
    let encoded: String = a
        .chars()
        .map(|c| {
            if c == '.' {
                "%2E".to_string()
            } else {
                c.to_string()
            }
        })
        .collect();
    let found = tokens_of(&format!("GET /x?t={encoded} HTTP/1.1\r\nHost: h\r\n\r\n"));
    assert_eq!(found, [a]);
}

#[test]
fn ordinary_values_are_not_tokens() {
    let raw = "GET /search?q=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee&lang=en&v=e.e.e&w=eyJhbGciOiJub25lIn0 HTTP/1.1\r\n\
        Host: example.com\r\n\
        Accept: text/html,application/xhtml+xml\r\n\
        User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36\r\n\
        Cookie: a=1; b=eeeeeeeeeeeeeeeeeeeeeeeeee.eeeeeeeeeeeeeeeeeeeeee.eeeeeeeeeeeeeeeeeeee\r\n\
        Referer: https://example.com/eyJhbGciOiJIUzI1NiJ9\r\n\r\n";
    assert!(tokens_of(raw).is_empty(), "{:?}", tokens_of(raw));
    assert!(tokens_of("GET / HTTP/1.1\r\nHost: h\r\n\r\n").is_empty());
}

// ------------------------------------------------------------------ passive checks

// ------------------------------------------------------------------ active check

// ------------------------------------------------------------------ jku / x5u
