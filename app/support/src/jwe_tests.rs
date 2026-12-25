//! Known answers from the RFCs (`jwe_rfc_vectors.json`, cut out of the RFC
//! texts by `scripts/jose-rfc-vectors.py`), then round trips and refusals.

use std::collections::VecDeque;

use super::*;
use crate::jose::parse_key;

fn vectors() -> Value {
    serde_json::from_str(include_str!("jwe_rfc_vectors.json")).unwrap()
}

fn text<'a>(v: &'a Value, name: &str) -> &'a str {
    v[name]
        .as_str()
        .unwrap_or_else(|| panic!("no {name} in {v}"))
}

fn hex(v: &Value, name: &str) -> Vec<u8> {
    let t = text(v, name);
    (0..t.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&t[i..i + 2], 16).unwrap())
        .collect()
}

fn b64(v: &Value, name: &str) -> Vec<u8> {
    B64.decode(text(v, name)).unwrap()
}

/// What a case decrypts with: its password, its `oct` key or its RSA or EC
/// key.
enum Holder {
    Secret(Vec<u8>),
    Key(Key),
}

impl Holder {
    fn of(case: &Value) -> Holder {
        if let Some(p) = case["password"].as_str() {
            return Holder::Secret(p.as_bytes().to_vec());
        }
        let jwk = &case["jwk"];
        if jwk["kty"] == "oct" {
            Holder::Secret(b64(jwk, "k"))
        } else {
            Holder::Key(parse_key(&jwk.to_string()).unwrap())
        }
    }

    fn with(&self) -> With<'_> {
        match self {
            Holder::Secret(s) => With::Secret(s),
            Holder::Key(k) => With::Key(k),
        }
    }
}

/// A random source that hands out the RFC's own "generated" values.
fn scripted(values: Vec<Vec<u8>>) -> impl FnMut(&mut [u8]) {
    let mut left: VecDeque<Vec<u8>> = values.into();
    move |out: &mut [u8]| {
        let next = left.pop_front().expect("more random values asked for");
        assert_eq!(next.len(), out.len(), "a random value of another length");
        out.copy_from_slice(&next);
    }
}

#[test]
fn aes_key_wrap_matches_rfc_3394() {
    let all = vectors();
    let cases = all["rfc3394"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    for case in cases {
        let (kek, key, wrapped) = (hex(case, "kek"), hex(case, "key"), hex(case, "wrapped"));
        assert_eq!(
            aes_wrap(&kek, &key).unwrap(),
            wrapped,
            "{}",
            case["section"]
        );
        assert_eq!(aes_unwrap(&kek, &wrapped).unwrap(), key);
        let mut other = kek.clone();
        other[0] ^= 1;
        assert!(aes_unwrap(&other, &wrapped).is_err());
    }
}

#[test]
fn aes_cbc_hmac_matches_rfc_7518_appendix_b() {
    let all = vectors();
    let cases = all["rfc7518_b"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for case in cases {
        let enc = text(case, "enc");
        let (k, iv, a) = (hex(case, "k"), hex(case, "iv"), hex(case, "a"));
        let (p, e, t) = (hex(case, "p"), hex(case, "e"), hex(case, "t"));
        assert_eq!(seal(enc, &k, &iv, &a, &p).unwrap(), (e.clone(), t.clone()));
        assert_eq!(open(enc, &k, &iv, &a, &e, &t).unwrap(), p);
        let mut changed = t.clone();
        changed[0] ^= 1;
        assert!(open(enc, &k, &iv, &a, &e, &changed).is_err());
        assert!(open(enc, &k, &iv, b"other", &e, &t).is_err());
    }
}

#[test]
fn ecdh_es_agrees_on_the_key_of_rfc_7518_appendix_c() {
    let all = vectors();
    let case = &all["rfc7518_c"];
    let (alice, bob) = (&case["alice"], &case["bob"]);
    let point = |jwk: &Value| [&[4u8][..], &b64(jwk, "x"), &b64(jwk, "y")].concat();
    let derived = |z: &[u8]| {
        concat_kdf(
            z,
            text(case, "enc"),
            &b64(case, "apu"),
            &b64(case, "apv"),
            16,
        )
    };
    let from_alice = ecdh(Curve::P256, &b64(alice, "d"), &point(bob)).unwrap();
    let from_bob = ecdh(Curve::P256, &b64(bob, "d"), &point(alice)).unwrap();
    assert_eq!(derived(&from_alice), b64(case, "derived"));
    assert_eq!(derived(&from_bob), b64(case, "derived"));
    // The public point the code works out for a private key is the RFC's.
    assert_eq!(
        ec_public(Curve::P256, &b64(alice, "d")).unwrap(),
        point(alice)
    );
}

#[test]
fn the_tokens_of_rfc_7516_decrypt() {
    let all = vectors();
    let cases = all["rfc7516_a"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for case in cases {
        let jwe = Jwe::parse(text(case, "compact")).unwrap();
        let holder = Holder::of(case);
        let plain = decrypt(&jwe, holder.with()).unwrap();
        assert_eq!(
            String::from_utf8(plain).unwrap(),
            text(case, "plaintext"),
            "{}",
            case["section"]
        );
    }
    let algorithms: Vec<String> = cases
        .iter()
        .map(|c| Jwe::parse(text(c, "compact")).unwrap().alg())
        .collect();
    assert_eq!(algorithms, ["RSA-OAEP", "RSA1_5", "A128KW"]);
}

#[test]
fn the_password_protected_key_of_rfc_7517_decrypts() {
    let all = vectors();
    let case = &all["rfc7517_c"];
    let jwe = Jwe::parse(text(case, "compact")).unwrap();
    assert_eq!(jwe.alg(), "PBES2-HS256+A128KW");
    let plain = decrypt(&jwe, With::Secret(text(case, "password").as_bytes())).unwrap();
    let key: Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(key["kty"], "RSA");
    assert_eq!(key["kid"], "juliet@capulet.lit");
    let wrong = decrypt(&jwe, With::Secret(b"another password")).unwrap_err();
    assert!(wrong.0.contains("password"), "{wrong}");
}

/// RFC 7520 section 5: every token decrypts to the cookbook's plaintext, and
/// encrypting that plaintext with the RFC's "generated" values gives the
/// RFC's token byte for byte (where the key encryption is not randomized
/// and the compressor's output is not part of the answer).
#[test]
fn the_cookbook_tokens_decrypt_and_are_made_again_byte_for_byte() {
    let all = vectors();
    let quote = text(&all["rfc7520"], "plaintext");
    let cases = all["rfc7520"]["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    let mut made_again = Vec::new();
    for case in cases {
        let section = text(case, "section");
        let compact = text(case, "compact");
        let jwe = Jwe::parse(compact).unwrap();
        let holder = Holder::of(case);
        let plain = decrypt(&jwe, holder.with()).unwrap_or_else(|e| panic!("{section}: {e}"));
        if section == "5.3" {
            // Its plaintext is the key set of RFC 7520 figure 95.
            let keys: Value = serde_json::from_slice(&plain).unwrap();
            assert_eq!(
                keys["keys"][0]["kid"],
                "77c7e2b8-6e13-45cf-8672-617b5b45243a"
            );
        } else {
            assert_eq!(
                String::from_utf8(plain.clone()).unwrap(),
                quote,
                "{section}"
            );
        }
        let header = String::from_utf8(b64(case, "header")).unwrap();
        let iv = b64(case, "iv");
        let randoms = match section {
            // RSA encryption is randomized: check the content encryption.
            "5.1" | "5.2" => {
                let (ciphertext, tag) = seal(
                    &jwe.enc(),
                    &b64(case, "cek"),
                    &iv,
                    jwe.header_b64.as_bytes(),
                    &plain,
                )
                .unwrap();
                assert_eq!(B64.encode(ciphertext), jwe.ciphertext_b64, "{section}");
                assert_eq!(B64.encode(tag), jwe.tag_b64, "{section}");
                continue;
            }
            // The compressor may make other bytes than the RFC's did.
            "5.9" => {
                assert_eq!(inflate(&b64(case, "compressed")).unwrap(), quote.as_bytes());
                continue;
            }
            "5.3" | "5.8" => vec![b64(case, "cek"), iv],
            "5.4" => vec![b64(&case["ephemeral"], "d"), b64(case, "cek"), iv],
            "5.5" => vec![b64(&case["ephemeral"], "d"), iv],
            "5.6" => vec![iv],
            "5.7" => vec![b64(case, "cek"), b64(case, "wrap_iv"), iv],
            other => panic!("no plan for {other}"),
        };
        // To encrypt, an EC key's public half is enough.
        let public = match &holder {
            Holder::Key(k) => Some(parse_key(&k.public_jwk().to_string()).unwrap()),
            Holder::Secret(_) => None,
        };
        let with = public.as_ref().map_or(holder.with(), With::Key);
        let again = encrypt_from(&header, &plain, with, &mut scripted(randoms))
            .unwrap_or_else(|e| panic!("{section}: {e}"));
        assert_eq!(again, compact, "{section}");
        made_again.push(jwe.alg());
    }
    assert_eq!(
        made_again,
        [
            "PBES2-HS512+A256KW",
            "ECDH-ES+A128KW",
            "ECDH-ES",
            "dir",
            "A256GCMKW",
            "A128KW"
        ]
    );
    // 5.5 names the key both sides agree on.
    let direct = &cases[4];
    let z = ecdh(
        Curve::P256,
        &b64(&direct["ephemeral"], "d"),
        &[
            &[4u8][..],
            &b64(&direct["jwk"], "x"),
            &b64(&direct["jwk"], "y"),
        ]
        .concat(),
    )
    .unwrap();
    assert_eq!(
        concat_kdf(&z, "A128CBC-HS256", &[], &[], 32),
        b64(direct, "agreed")
    );
}

fn rsa_key() -> Key {
    let all = vectors();
    parse_key(&all["rfc7516_a"][0]["jwk"].to_string()).unwrap()
}

fn ec_key(section: usize) -> Key {
    let all = vectors();
    parse_key(&all["rfc7520"]["cases"][section]["jwk"].to_string()).unwrap()
}

#[test]
fn every_algorithm_and_content_encryption_round_trips() {
    let (rsa, p384, p256) = (rsa_key(), ec_key(3), ec_key(4));
    let plain = "{\"sub\":\"alice\",\"admin\":true} \u{2013} and more than one block of it";
    for &alg in KEY_ALGORITHMS {
        for &enc in CONTENT_ALGORITHMS {
            let secret: Vec<u8> = match alg {
                "dir" => vec![7; content_key_len(enc).unwrap()],
                a if is_pbes2(a) => b"correct horse".to_vec(),
                a => vec![9; wrap_len(a).unwrap_or(0)],
            };
            let curve = if enc.starts_with("A128") {
                &p256
            } else {
                &p384
            };
            let with = match alg {
                a if is_rsa(a) => With::Key(&rsa),
                a if is_ecdh(a) => With::Key(curve),
                _ => With::Secret(&secret),
            };
            // Few rounds: the default would take seconds in a test build.
            let header = format!(r#"{{"alg":"{alg}","enc":"{enc}","p2c":1000,"kid":"k1"}}"#);
            let token = encrypt(&header, plain.as_bytes(), with)
                .unwrap_or_else(|e| panic!("{alg} {enc}: {e}"));
            let jwe = Jwe::parse(&token).unwrap();
            assert_eq!((jwe.alg().as_str(), jwe.enc().as_str()), (alg, enc));
            assert_eq!(jwe.header().unwrap()["kid"], "k1");
            let back = decrypt(&jwe, with).unwrap_or_else(|e| panic!("{alg} {enc}: {e}"));
            assert_eq!(back, plain.as_bytes(), "{alg} {enc}");
            // The plaintext is not in the token, and a changed token is refused.
            assert!(!token.contains("alice"));
            let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
            let flipped = if parts[3].starts_with('A') { "B" } else { "A" };
            parts[3].replace_range(0..1, flipped);
            let changed = Jwe::parse(&parts.join(".")).unwrap();
            assert!(decrypt(&changed, with).is_err(), "{alg} {enc}");
        }
    }
}

#[test]
fn a_header_is_sent_as_written_and_takes_the_members_the_algorithm_sets() {
    let key = [3u8; 16];
    // Order, escapes and number spelling stay; white space goes.
    let header = "{ \"enc\" : \"A128GCM\", \"x\\u002d1\" : 1.0, \"alg\" : \"A128KW\" }";
    let token = encrypt(header, b"p", With::Secret(&key)).unwrap();
    let jwe = Jwe::parse(&token).unwrap();
    assert_eq!(
        jwe.header_text(),
        r#"{"enc":"A128GCM","x\u002d1":1.0,"alg":"A128KW"}"#
    );
    // An old epk, iv and tag are replaced in their place; p2s and p2c are
    // added when the header has none.
    let ec = ec_key(4);
    let header =
        r#"{"alg":"ECDH-ES","epk":{"kty":"EC","crv":"P-256","x":"old","y":"old"},"enc":"A128GCM"}"#;
    let token = encrypt(header, b"p", With::Key(&ec)).unwrap();
    let text = Jwe::parse(&token).unwrap().header_text();
    assert!(text.starts_with(r#"{"alg":"ECDH-ES","epk":{"kty":"EC","crv":"P-256","x":""#));
    assert!(text.ends_with(r#""},"enc":"A128GCM"}"#) && !text.contains("old"));
    assert_eq!(
        decrypt(&Jwe::parse(&token).unwrap(), With::Key(&ec)).unwrap(),
        b"p"
    );
    let header = r#"{"alg":"PBES2-HS256+A128KW","enc":"A128GCM","p2c":2}"#;
    let token = encrypt(header, b"p", With::Secret(b"pw")).unwrap();
    let head = Jwe::parse(&token).unwrap().header().unwrap();
    assert_eq!(head["p2c"], 2);
    assert_eq!(B64.decode(head["p2s"].as_str().unwrap()).unwrap().len(), 16);
}

#[test]
fn compressed_plaintext_round_trips_and_a_bomb_is_refused() {
    let key = [5u8; 16];
    let header = r#"{"alg":"dir","enc":"A128GCM","zip":"DEF"}"#;
    let plain = vec![b'a'; 100_000];
    let token = encrypt(header, &plain, With::Secret(&key)).unwrap();
    assert!(token.len() < 2_000, "the plaintext was not compressed");
    let jwe = Jwe::parse(&token).unwrap();
    assert_eq!(decrypt(&jwe, With::Secret(&key)).unwrap(), plain);

    let bomb = vec![0u8; MAX_INFLATED + 1];
    let token = encrypt(header, &bomb, With::Secret(&key)).unwrap();
    let e = decrypt(&Jwe::parse(&token).unwrap(), With::Secret(&key)).unwrap_err();
    assert!(e.0.contains("larger than 16 MiB"), "{e}");

    let other = r#"{"alg":"dir","enc":"A128GCM","zip":"GZ"}"#;
    assert!(encrypt(other, b"p", With::Secret(&key)).is_err());
}

#[test]
fn what_cannot_work_is_refused_with_its_reason() {
    let rsa = rsa_key();
    let public = parse_key(&rsa.public_jwk().to_string()).unwrap();
    let reason = |r: Result<Vec<u8>, SignError>| r.unwrap_err().0;
    let token = encrypt(
        r#"{"alg":"RSA-OAEP-256","enc":"A256GCM"}"#,
        b"p",
        With::Key(&public),
    )
    .unwrap();
    let jwe = Jwe::parse(&token).unwrap();
    // A public key encrypts and cannot decrypt; a secret is the wrong kind.
    assert!(reason(decrypt(&jwe, With::Key(&public))).contains("private key is needed"));
    assert!(reason(decrypt(&jwe, With::Secret(b"s"))).contains("an RSA key"));
    assert!(reason(decrypt(&jwe, With::Key(&ec_key(4)))).contains("private key is needed"));
    assert_eq!(decrypt(&jwe, With::Key(&rsa)).unwrap(), b"p");

    let make = |header: &str, with| encrypt(header, b"p", with).unwrap_err().0;
    assert!(
        make(
            r#"{"alg":"A128KW","enc":"A128GCM"}"#,
            With::Secret(&[1; 15])
        )
        .contains("16 bytes")
    );
    assert!(make(r#"{"alg":"dir","enc":"A256GCM"}"#, With::Secret(&[1; 16])).contains("32 bytes"));
    assert!(make(r#"{"alg":"A128KW","enc":"A128GCM"}"#, With::Key(&rsa)).contains("shared key"));
    assert!(make(r#"{"alg":"ECDH-ES","enc":"A128GCM"}"#, With::Key(&rsa)).contains("EC key"));
    assert!(
        make(r#"{"alg":"none","enc":"A128GCM"}"#, With::Secret(b"s")).contains("not supported")
    );
    assert!(make(r#"{"alg":"dir","enc":"A128CTR"}"#, With::Secret(b"s")).contains("not supported"));
    assert!(make(r#"{"alg":"dir"}"#, With::Secret(b"s")).contains("\"enc\""));
    assert!(make("[1]", With::Secret(b"s")).contains("JSON object"));
    assert!(make("{", With::Secret(b"s")).contains("not valid JSON"));

    // A token that asks for more PBKDF2 rounds than the limit is not run.
    let head = B64.encode(format!(
        r#"{{"alg":"PBES2-HS256+A128KW","enc":"A128GCM","p2s":"AAAA","p2c":{}}}"#,
        MAX_PBES2_ROUNDS + 1
    ));
    let greedy = Jwe::parse(&format!("{head}.AAAA.AAAA.AAAA.AAAA")).unwrap();
    assert!(reason(decrypt(&greedy, With::Secret(b"pw"))).contains("is refused"));
}

#[test]
fn an_algorithm_name_from_a_token_is_read_without_trust() {
    assert_eq!(wrap_len("ECDH-ES+A192KW"), Some(24));
    assert_eq!(wrap_len("A256GCMKW"), Some(32));
    for odd in ["KW", "A1KW", "\u{e9}\u{e9}KW", "A512KW", "dir", ""] {
        assert_eq!(wrap_len(odd), None, "{odd:?}");
    }
    let head = B64.encode("{\"alg\":\"\u{e9}\u{e9}KW\",\"enc\":\"A128GCM\"}");
    let jwe = Jwe::parse(&format!("{head}.AAAA.AAAA.AAAA.AAAA")).unwrap();
    let e = decrypt(&jwe, With::Secret(&[0; 16])).unwrap_err();
    assert!(e.0.contains("is not supported"), "{e}");
}

#[test]
fn only_a_compact_jwe_is_read_as_one() {
    let head = B64.encode(r#"{"alg":"dir","enc":"A128GCM"}"#);
    assert!(Jwe::parse(&format!("{head}..AAAA.AAAA.AAAA")).is_some());
    // A signed token, a header without enc, a part that is not base64url.
    assert!(Jwe::parse("eyJhbGciOiJIUzI1NiJ9.e30.c2ln").is_none());
    let no_enc = B64.encode(r#"{"alg":"dir"}"#);
    assert!(Jwe::parse(&format!("{no_enc}..AAAA.AAAA.AAAA")).is_none());
    assert!(Jwe::parse(&format!("{head}..AA+A.AAAA.AAAA")).is_none());
    assert!(Jwe::parse("....").is_none());
}

#[test]
fn errors_do_not_quote_the_key() {
    let secret = b"0123456789abcdeX";
    let token = encrypt(
        r#"{"alg":"A128KW","enc":"A128GCM"}"#,
        b"p",
        With::Secret(b"0123456789abcdef"),
    )
    .unwrap();
    let e = decrypt(&Jwe::parse(&token).unwrap(), With::Secret(secret)).unwrap_err();
    assert!(!e.0.contains("0123456789"), "{e}");
    assert!(e.0.contains("not the key the token was made with"), "{e}");
}
