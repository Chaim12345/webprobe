//! JSON Web Encryption in its compact form (RFC 7516): read a token, decrypt
//! it with a key, a shared secret or a password, and encrypt a new one.
//!
//! Key management (RFC 7518 section 4): `dir`, `A128KW`/`A192KW`/`A256KW`,
//! `A128GCMKW`/`A192GCMKW`/`A256GCMKW`, `PBES2-HS256+A128KW` and its two
//! larger forms, `RSA1_5`, `RSA-OAEP`, `RSA-OAEP-256`/`-384`/`-512`, and
//! `ECDH-ES` alone or with an AES key wrap, on P-256 and P-384.
//! Content encryption (section 5): `A128CBC-HS256`, `A192CBC-HS384`,
//! `A256CBC-HS512`, `A128GCM`, `A192GCM`, `A256GCM`. `zip: DEF` is read and
//! written.
//!
//! This is a tester's tool: it decrypts what it is given a key for and says
//! plainly why it could not. Errors never quote key material.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt};
use aes_gcm::aes::{Aes128, Aes192, Aes256};
use base64::Engine;
use serde_json::{Map, Value};
use sha2::Digest;

use crate::jose::{Curve, EcParts, Key};
use crate::jwt::SignError;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// The key management algorithms, in the order a list shows them.
pub const KEY_ALGORITHMS: &[&str] = &[
    "dir",
    "A128KW",
    "A192KW",
    "A256KW",
    "A128GCMKW",
    "A192GCMKW",
    "A256GCMKW",
    "PBES2-HS256+A128KW",
    "PBES2-HS384+A192KW",
    "PBES2-HS512+A256KW",
    "RSA-OAEP",
    "RSA-OAEP-256",
    "RSA-OAEP-384",
    "RSA-OAEP-512",
    "RSA1_5",
    "ECDH-ES",
    "ECDH-ES+A128KW",
    "ECDH-ES+A192KW",
    "ECDH-ES+A256KW",
];

/// The content encryption algorithms.
pub const CONTENT_ALGORITHMS: &[&str] = &[
    "A128GCM",
    "A192GCM",
    "A256GCM",
    "A128CBC-HS256",
    "A192CBC-HS384",
    "A256CBC-HS512",
];

/// Most PBKDF2 rounds a token may ask for: a token from a server names its
/// own count, and a huge one would only keep the tester waiting.
pub const MAX_PBES2_ROUNDS: u64 = 10_000_000;
/// The PBKDF2 rounds of a token made here whose header names none.
pub const DEFAULT_PBES2_ROUNDS: u64 = 600_000;
/// Most bytes a compressed plaintext may inflate to.
pub const MAX_INFLATED: usize = 16 << 20;

/// A compact JWE: five base64url parts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Jwe {
    pub raw: String,
    pub header_b64: String,
    pub key_b64: String,
    pub iv_b64: String,
    pub ciphertext_b64: String,
    pub tag_b64: String,
}

fn b64d(s: &str) -> Option<Vec<u8>> {
    B64.decode(s).ok()
}

fn error(text: impl Into<String>) -> SignError {
    SignError(text.into())
}

impl Jwe {
    /// The token, when `s` is five base64url parts whose first is a JSON
    /// object naming `alg` and `enc`.
    pub fn parse(s: &str) -> Option<Jwe> {
        let parts: Vec<&str> = s.split('.').collect();
        let &[header, key, iv, ciphertext, tag] = parts.as_slice() else {
            return None;
        };
        if header.is_empty() || parts.iter().any(|p| b64d(p).is_none()) {
            return None;
        }
        let jwe = Jwe {
            raw: s.to_string(),
            header_b64: header.to_string(),
            key_b64: key.to_string(),
            iv_b64: iv.to_string(),
            ciphertext_b64: ciphertext.to_string(),
            tag_b64: tag.to_string(),
        };
        let head = jwe.header()?;
        (head.get("alg")?.is_string() && head.get("enc")?.is_string()).then_some(jwe)
    }

    /// The protected header.
    pub fn header(&self) -> Option<Map<String, Value>> {
        match serde_json::from_slice(&b64d(&self.header_b64)?).ok()? {
            Value::Object(map) => Some(map),
            _ => None,
        }
    }

    /// The protected header's text as it was sent.
    pub fn header_text(&self) -> String {
        b64d(&self.header_b64)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    }

    fn member(&self, name: &str) -> String {
        self.header()
            .and_then(|h| h.get(name)?.as_str().map(str::to_string))
            .unwrap_or_default()
    }

    /// The key management algorithm.
    pub fn alg(&self) -> String {
        self.member("alg")
    }

    /// The content encryption algorithm.
    pub fn enc(&self) -> String {
        self.member("enc")
    }
}

/// What a token is decrypted or encrypted with.
#[derive(Clone, Copy)]
pub enum With<'a> {
    /// An RSA or EC key: the private half decrypts, the public one encrypts.
    Key(&'a Key),
    /// A shared key (`dir`, AES key wrap) or a password (PBES2).
    Secret(&'a [u8]),
}

/// What kind of key an algorithm takes, for a hint beside a list.
pub fn needs(alg: &str) -> &'static str {
    match alg {
        "dir" => "a shared key as long as the content key",
        a if a.starts_with("PBES2") => "a password",
        a if a.starts_with("RSA") => "an RSA key",
        a if a.starts_with("ECDH") => "an EC key",
        "A128KW" | "A128GCMKW" => "a shared key of 16 bytes",
        "A192KW" | "A192GCMKW" => "a shared key of 24 bytes",
        "A256KW" | "A256GCMKW" => "a shared key of 32 bytes",
        _ => "a key",
    }
}

/// Bytes of the content key of `enc`.
fn content_key_len(enc: &str) -> Result<usize, SignError> {
    Ok(match enc {
        "A128GCM" => 16,
        "A192GCM" => 24,
        "A256GCM" | "A128CBC-HS256" => 32,
        "A192CBC-HS384" => 48,
        "A256CBC-HS512" => 64,
        other => {
            return Err(error(format!(
                "content encryption {other:?} is not supported"
            )));
        }
    })
}

fn iv_len(enc: &str) -> usize {
    if enc.ends_with("GCM") { 12 } else { 16 }
}

/// The AES key wrap size of a key management algorithm, in bytes.
fn wrap_len(alg: &str) -> Option<usize> {
    let size = alg.strip_suffix("GCMKW").or(alg.strip_suffix("KW"))?;
    match size.get(size.len().checked_sub(3)?..)? {
        "128" => Some(16),
        "192" => Some(24),
        "256" => Some(32),
        _ => None,
    }
}

// ----- AES: one block, key wrap, CBC, GCM -----

enum Aes {
    K128(Aes128),
    K192(Aes192),
    K256(Aes256),
}

impl Aes {
    fn new(key: &[u8]) -> Result<Aes, SignError> {
        let made = match key.len() {
            16 => Aes128::new_from_slice(key).ok().map(Aes::K128),
            24 => Aes192::new_from_slice(key).ok().map(Aes::K192),
            32 => Aes256::new_from_slice(key).ok().map(Aes::K256),
            _ => None,
        };
        made.ok_or_else(|| {
            error(format!(
                "an AES key is 16, 24 or 32 bytes, not {}",
                key.len()
            ))
        })
    }

    fn encrypt(&self, block: &mut [u8; 16]) {
        let b = block.into();
        match self {
            Aes::K128(c) => c.encrypt_block(b),
            Aes::K192(c) => c.encrypt_block(b),
            Aes::K256(c) => c.encrypt_block(b),
        }
    }

    fn decrypt(&self, block: &mut [u8; 16]) {
        let b = block.into();
        match self {
            Aes::K128(c) => c.decrypt_block(b),
            Aes::K192(c) => c.decrypt_block(b),
            Aes::K256(c) => c.decrypt_block(b),
        }
    }
}

const WRAP_IV: [u8; 8] = [0xa6; 8];

/// The block of one key wrap step: `a` and the 64-bit word `r`.
fn wrap_block(a: &[u8; 8], r: &[u8]) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(a);
    b[8..].copy_from_slice(r);
    b
}

fn wrap_step(n: usize, j: usize, i: usize) -> [u8; 8] {
    ((n * j + i) as u64).to_be_bytes()
}

/// AES key wrap (RFC 3394) of `key` under `kek`.
pub fn aes_wrap(kek: &[u8], key: &[u8]) -> Result<Vec<u8>, SignError> {
    if key.len() < 16 || !key.len().is_multiple_of(8) {
        return Err(error(
            "AES key wrap takes a key of 16 bytes or more, in blocks of 8",
        ));
    }
    let aes = Aes::new(kek)?;
    let n = key.len() / 8;
    let mut a = WRAP_IV;
    let mut r = key.to_vec();
    for j in 0..6 {
        for i in 1..=n {
            let at = (i - 1) * 8;
            let mut b = wrap_block(&a, &r[at..at + 8]);
            aes.encrypt(&mut b);
            a.copy_from_slice(&b[..8]);
            for (x, t) in a.iter_mut().zip(wrap_step(n, j, i)) {
                *x ^= t;
            }
            r[at..at + 8].copy_from_slice(&b[8..]);
        }
    }
    Ok([a.as_slice(), &r].concat())
}

/// The key that [`aes_wrap`] wrapped under `kek`; an error when `kek` is not
/// the key it was wrapped with.
pub fn aes_unwrap(kek: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, SignError> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return Err(error("the encrypted key is not an AES key wrap"));
    }
    let aes = Aes::new(kek)?;
    let n = wrapped.len() / 8 - 1;
    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[..8]);
    let mut r = wrapped[8..].to_vec();
    for j in (0..6).rev() {
        for i in (1..=n).rev() {
            let at = (i - 1) * 8;
            for (x, t) in a.iter_mut().zip(wrap_step(n, j, i)) {
                *x ^= t;
            }
            let mut b = wrap_block(&a, &r[at..at + 8]);
            aes.decrypt(&mut b);
            a.copy_from_slice(&b[..8]);
            r[at..at + 8].copy_from_slice(&b[8..]);
        }
    }
    if a != WRAP_IV {
        return Err(error(
            "the key does not unwrap the content key: it is not the key the token was made with",
        ));
    }
    Ok(r)
}

fn cbc_encrypt(aes: &Aes, iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    let pad = 16 - plain.len() % 16;
    let mut data = plain.to_vec();
    data.resize(plain.len() + pad, pad as u8);
    let mut previous = *iv;
    for block in data.as_chunks_mut::<16>().0 {
        for (b, p) in block.iter_mut().zip(previous) {
            *b ^= p;
        }
        aes.encrypt(block);
        previous = *block;
    }
    data
}

fn cbc_decrypt(aes: &Aes, iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, SignError> {
    let bad = || error("the ciphertext is not whole AES-CBC blocks with padding");
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(bad());
    }
    let mut out = Vec::with_capacity(data.len());
    let mut previous = *iv;
    for chunk in data.as_chunks::<16>().0 {
        let mut block = *chunk;
        aes.decrypt(&mut block);
        out.extend(block.iter().zip(previous).map(|(b, p)| b ^ p));
        previous = *chunk;
    }
    let pad = usize::from(*out.last().ok_or_else(bad)?);
    if pad == 0
        || pad > 16
        || out[out.len() - pad..]
            .iter()
            .any(|&b| usize::from(b) != pad)
    {
        return Err(bad());
    }
    out.truncate(out.len() - pad);
    Ok(out)
}

fn gcm_with<C: Aead + KeyInit>(
    key: &[u8],
    iv: &[u8],
    payload: Payload<'_, '_>,
    seal: bool,
) -> Option<Vec<u8>> {
    let cipher = C::new_from_slice(key).ok()?;
    let nonce = iv.try_into().ok()?;
    if seal {
        cipher.encrypt(nonce, payload).ok()
    } else {
        cipher.decrypt(nonce, payload).ok()
    }
}

/// AES-GCM with a 96-bit IV. Sealing gives ciphertext then tag; opening
/// takes them in that form.
fn gcm(key: &[u8], iv: &[u8], aad: &[u8], msg: &[u8], seal: bool) -> Result<Vec<u8>, SignError> {
    use aes_gcm::aead::consts::U12;
    if iv.len() != 12 {
        return Err(error(format!(
            "an AES-GCM initialization vector is 12 bytes, not {}",
            iv.len()
        )));
    }
    let payload = Payload { msg, aad };
    let out = match key.len() {
        16 => gcm_with::<aes_gcm::Aes128Gcm>(key, iv, payload, seal),
        24 => gcm_with::<aes_gcm::AesGcm<Aes192, U12>>(key, iv, payload, seal),
        32 => gcm_with::<aes_gcm::Aes256Gcm>(key, iv, payload, seal),
        n => return Err(error(format!("an AES key is 16, 24 or 32 bytes, not {n}"))),
    };
    out.ok_or_else(|| {
        error(if seal {
            "AES-GCM encryption failed"
        } else {
            "the authentication tag does not match: the wrong key, or the token was changed"
        })
    })
}

// ----- content encryption (RFC 7518 section 5) -----

fn cbc_hmac_tag(enc: &str, mac_key: &[u8], aad: &[u8], iv: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let hs = match enc {
        "A128CBC-HS256" => "HS256",
        "A192CBC-HS384" => "HS384",
        _ => "HS512",
    };
    let bits = (aad.len() as u64) * 8;
    let input = [aad, iv, ciphertext, &bits.to_be_bytes()].concat();
    let mut mac = crate::jwt::hmac_for(hs, mac_key, &input).unwrap_or_default();
    mac.truncate(mac_key.len());
    mac
}

fn key_of_len<'a>(enc: &str, cek: &'a [u8]) -> Result<&'a [u8], SignError> {
    let want = content_key_len(enc)?;
    if cek.len() == want {
        Ok(cek)
    } else {
        Err(error(format!(
            "{enc} takes a content key of {want} bytes, and this one has {}",
            cek.len()
        )))
    }
}

fn iv_block(iv: &[u8]) -> Result<[u8; 16], SignError> {
    iv.try_into().map_err(|_| {
        error(format!(
            "an AES-CBC initialization vector is 16 bytes, not {}",
            iv.len()
        ))
    })
}

/// Ciphertext and authentication tag of `plain` under the content key.
pub fn seal(
    enc: &str,
    cek: &[u8],
    iv: &[u8],
    aad: &[u8],
    plain: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), SignError> {
    let cek = key_of_len(enc, cek)?;
    if enc.ends_with("GCM") {
        let mut out = gcm(cek, iv, aad, plain, true)?;
        let tag = out.split_off(out.len().saturating_sub(16));
        return Ok((out, tag));
    }
    let (mac_key, enc_key) = cek.split_at(cek.len() / 2);
    let ciphertext = cbc_encrypt(&Aes::new(enc_key)?, &iv_block(iv)?, plain);
    let tag = cbc_hmac_tag(enc, mac_key, aad, iv, &ciphertext);
    Ok((ciphertext, tag))
}

/// The plaintext, once the authentication tag has been checked.
pub fn open(
    enc: &str,
    cek: &[u8],
    iv: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, SignError> {
    let cek = key_of_len(enc, cek)?;
    if enc.ends_with("GCM") {
        return gcm(cek, iv, aad, &[ciphertext, tag].concat(), false);
    }
    let (mac_key, enc_key) = cek.split_at(cek.len() / 2);
    let expected = cbc_hmac_tag(enc, mac_key, aad, iv, ciphertext);
    // Every byte is compared: the time taken does not say where they differ.
    let differ = expected.len() != tag.len()
        || expected.iter().zip(tag).fold(0u8, |d, (a, b)| d | (a ^ b)) != 0;
    if differ {
        return Err(error(
            "the authentication tag does not match: the wrong key, or the token was changed",
        ));
    }
    cbc_decrypt(&Aes::new(enc_key)?, &iv_block(iv)?, ciphertext)
}

// ----- key management (RFC 7518 section 4) -----

/// The Concat KDF of RFC 7518 section 4.6.2 over SHA-256.
pub fn concat_kdf(z: &[u8], algorithm: &str, apu: &[u8], apv: &[u8], key_len: usize) -> Vec<u8> {
    let field = |b: &[u8]| [&(b.len() as u32).to_be_bytes()[..], b].concat();
    let info = [
        field(algorithm.as_bytes()),
        field(apu),
        field(apv),
        ((key_len * 8) as u32).to_be_bytes().to_vec(),
    ]
    .concat();
    let mut out = Vec::with_capacity(key_len + 32);
    let mut round = 1u32;
    while out.len() < key_len {
        let mut h = sha2::Sha256::new();
        h.update(round.to_be_bytes());
        h.update(z);
        h.update(&info);
        out.extend_from_slice(&h.finalize());
        round += 1;
    }
    out.truncate(key_len);
    out
}

/// The shared secret of our private scalar and their public point.
fn ecdh(curve: Curve, private: &[u8], public_point: &[u8]) -> Result<Vec<u8>, SignError> {
    let bad_private = || error("the EC private key could not be used");
    let bad_public = || error("the EC public key is not a point of the curve");
    Ok(match curve {
        Curve::P256 => {
            let secret = p256::SecretKey::from_slice(private).map_err(|_| bad_private())?;
            let public =
                p256::PublicKey::from_sec1_bytes(public_point).map_err(|_| bad_public())?;
            secret.diffie_hellman(&public).raw_secret_bytes().to_vec()
        }
        Curve::P384 => {
            let secret = p384::SecretKey::from_slice(private).map_err(|_| bad_private())?;
            let public =
                p384::PublicKey::from_sec1_bytes(public_point).map_err(|_| bad_public())?;
            secret.diffie_hellman(&public).raw_secret_bytes().to_vec()
        }
        Curve::P521 => {
            let secret = p521::SecretKey::from_slice(private).map_err(|_| bad_private())?;
            let public =
                p521::PublicKey::from_sec1_bytes(public_point).map_err(|_| bad_public())?;
            secret.diffie_hellman(&public).raw_secret_bytes().to_vec()
        }
    })
}

/// The uncompressed public point of a private scalar.
fn ec_public(curve: Curve, private: &[u8]) -> Result<Vec<u8>, SignError> {
    let bad = || error("the ephemeral EC key could not be made");
    Ok(match curve {
        Curve::P256 => p256::SecretKey::from_slice(private)
            .map_err(|_| bad())?
            .public_key()
            .to_sec1_bytes()
            .to_vec(),
        Curve::P384 => p384::SecretKey::from_slice(private)
            .map_err(|_| bad())?
            .public_key()
            .to_sec1_bytes()
            .to_vec(),
        Curve::P521 => p521::SecretKey::from_slice(private)
            .map_err(|_| bad())?
            .public_key()
            .to_sec1_bytes()
            .to_vec(),
    })
}

/// The key ECDH-ES agrees on: the content key itself for `ECDH-ES`, else
/// the key that wraps it.
fn ecdh_key(
    head: &Map<String, Value>,
    alg: &str,
    enc: &str,
    z: &[u8],
) -> Result<Vec<u8>, SignError> {
    let party = |name: &str| -> Result<Vec<u8>, SignError> {
        match head.get(name) {
            None => Ok(Vec::new()),
            Some(v) => v
                .as_str()
                .and_then(b64d)
                .ok_or_else(|| error(format!("the header's {name} is not base64url"))),
        }
    };
    let (name, len) = match wrap_len(alg) {
        Some(len) => (alg, len),
        None => (enc, content_key_len(enc)?),
    };
    Ok(concat_kdf(z, name, &party("apu")?, &party("apv")?, len))
}

fn rsa_private(key: &Key) -> Result<rsa::PrivateKey, SignError> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    let der = key
        .rsa_private_der()
        .ok_or_else(|| error("an RSA private key is needed to decrypt"))?;
    rsa::PrivateKey::from_pkcs1_der(der)
        .map_err(|e| error(format!("the RSA private key was refused: {e}")))
}

fn rsa_public(key: &Key) -> Result<rsa::PublicKey, SignError> {
    use rsa::pkcs1::DecodeRsaPublicKey;
    let der = key
        .rsa_public_pkcs1_der()
        .ok_or_else(|| error("an RSA key is needed for this algorithm"))?;
    rsa::PublicKey::from_pkcs1_der(&der)
        .map_err(|e| error(format!("the RSA public key was refused: {e}")))
}

fn rsa_decrypt(alg: &str, key: &Key, encrypted: &[u8]) -> Result<Vec<u8>, SignError> {
    let private = rsa_private(key)?;
    let rng = &mut crate::tls::OsRandom;
    match alg {
        "RSA1_5" => private.pkcs1v15_decrypt_with_rng(rng, encrypted),
        "RSA-OAEP" => private.oaep_decrypt_with_rng::<sha1_oaep::Sha1, _>(rng, encrypted),
        "RSA-OAEP-256" => private.oaep_decrypt_with_rng::<rsa::sha2::Sha256, _>(rng, encrypted),
        "RSA-OAEP-384" => private.oaep_decrypt_with_rng::<rsa::sha2::Sha384, _>(rng, encrypted),
        _ => private.oaep_decrypt_with_rng::<rsa::sha2::Sha512, _>(rng, encrypted),
    }
    .map_err(|_| {
        error(
            "the RSA key does not decrypt the content key: it is not the key the token was made for",
        )
    })
}

fn rsa_encrypt(alg: &str, key: &Key, cek: &[u8]) -> Result<Vec<u8>, SignError> {
    let public = rsa_public(key)?;
    let rng = &mut crate::tls::OsRandom;
    match alg {
        "RSA1_5" => public.pkcs1v15_encrypt_with_rng(rng, cek),
        "RSA-OAEP" => public.oaep_encrypt_with_rng::<sha1_oaep::Sha1, _>(rng, cek),
        "RSA-OAEP-256" => public.oaep_encrypt_with_rng::<rsa::sha2::Sha256, _>(rng, cek),
        "RSA-OAEP-384" => public.oaep_encrypt_with_rng::<rsa::sha2::Sha384, _>(rng, cek),
        _ => public.oaep_encrypt_with_rng::<rsa::sha2::Sha512, _>(rng, cek),
    }
    .map_err(|e| error(format!("RSA encryption failed: {e}")))
}

fn secret_of<'a>(with: With<'a>, alg: &str) -> Result<&'a [u8], SignError> {
    match with {
        With::Secret(s) => Ok(s),
        With::Key(_) => Err(error(format!(
            "{alg} takes {}, not an RSA or EC key",
            needs(alg)
        ))),
    }
}

fn key_of<'a>(with: With<'a>, alg: &str) -> Result<&'a Key, SignError> {
    match with {
        With::Key(k) => Ok(k),
        With::Secret(_) => Err(error(format!("{alg} takes {}", needs(alg)))),
    }
}

fn kek_of<'a>(with: With<'a>, alg: &str, len: usize) -> Result<&'a [u8], SignError> {
    let kek = secret_of(with, alg)?;
    if kek.len() == len {
        Ok(kek)
    } else {
        Err(error(format!(
            "{alg} takes a shared key of {len} bytes, and this one has {}",
            kek.len()
        )))
    }
}

fn header_bytes(head: &Map<String, Value>, name: &str) -> Result<Vec<u8>, SignError> {
    head.get(name)
        .and_then(Value::as_str)
        .and_then(b64d)
        .ok_or_else(|| error(format!("the header has no usable {name}")))
}

/// The key PBES2 derives from a password (RFC 7518 section 4.8).
fn pbes2_key(
    alg: &str,
    password: &[u8],
    salt_input: &[u8],
    rounds: u64,
) -> Result<Vec<u8>, SignError> {
    let (hash, len) = match alg {
        "PBES2-HS256+A128KW" => (ring::pbkdf2::PBKDF2_HMAC_SHA256, 16),
        "PBES2-HS384+A192KW" => (ring::pbkdf2::PBKDF2_HMAC_SHA384, 24),
        _ => (ring::pbkdf2::PBKDF2_HMAC_SHA512, 32),
    };
    if rounds > MAX_PBES2_ROUNDS {
        return Err(error(format!(
            "the header asks for {rounds} PBKDF2 rounds (p2c); more than {MAX_PBES2_ROUNDS} is refused"
        )));
    }
    let rounds = u32::try_from(rounds)
        .ok()
        .and_then(std::num::NonZeroU32::new)
        .ok_or_else(|| error("the header's p2c must be 1 or more"))?;
    let salt = [alg.as_bytes(), &[0], salt_input].concat();
    let mut out = vec![0u8; len];
    ring::pbkdf2::derive(hash, rounds, &salt, password, &mut out);
    Ok(out)
}

fn is_pbes2(alg: &str) -> bool {
    matches!(
        alg,
        "PBES2-HS256+A128KW" | "PBES2-HS384+A192KW" | "PBES2-HS512+A256KW"
    )
}

fn is_rsa(alg: &str) -> bool {
    matches!(
        alg,
        "RSA1_5" | "RSA-OAEP" | "RSA-OAEP-256" | "RSA-OAEP-384" | "RSA-OAEP-512"
    )
}

fn is_ecdh(alg: &str) -> bool {
    matches!(
        alg,
        "ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A192KW" | "ECDH-ES+A256KW"
    )
}

fn unsupported(alg: &str) -> SignError {
    error(format!("key management {alg:?} is not supported"))
}

/// The content key of a token.
fn content_key(
    head: &Map<String, Value>,
    alg: &str,
    enc: &str,
    encrypted: &[u8],
    with: With<'_>,
) -> Result<Vec<u8>, SignError> {
    match alg {
        "dir" => Ok(secret_of(with, alg)?.to_vec()),
        "A128KW" | "A192KW" | "A256KW" => {
            aes_unwrap(kek_of(with, alg, wrap_len(alg).unwrap_or(0))?, encrypted)
        }
        "A128GCMKW" | "A192GCMKW" | "A256GCMKW" => {
            let kek = kek_of(with, alg, wrap_len(alg).unwrap_or(0))?;
            let iv = header_bytes(head, "iv")?;
            let tag = header_bytes(head, "tag")?;
            gcm(kek, &iv, &[], &[encrypted, &tag].concat(), false).map_err(|_| {
                error("the key does not unwrap the content key: it is not the key the token was made with")
            })
        }
        a if is_pbes2(a) => {
            let salt = header_bytes(head, "p2s")?;
            let rounds = head
                .get("p2c")
                .and_then(Value::as_u64)
                .ok_or_else(|| error("the header has no usable p2c"))?;
            let kek = pbes2_key(alg, secret_of(with, alg)?, &salt, rounds)?;
            aes_unwrap(&kek, encrypted)
                .map_err(|_| error("the password does not unwrap the content key"))
        }
        a if is_rsa(a) => rsa_decrypt(alg, key_of(with, alg)?, encrypted),
        a if is_ecdh(a) => {
            let key = key_of(with, alg)?;
            let EcParts { curve, private, .. } = key
                .ec_parts()
                .ok_or_else(|| error(format!("{alg} takes an EC key")))?;
            let private = private.ok_or_else(|| error("an EC private key is needed to decrypt"))?;
            let epk = head
                .get("epk")
                .ok_or_else(|| error("the header has no epk"))?;
            let theirs = crate::jose::parse_key(&epk.to_string())
                .map_err(|_| error("the header's epk is not a usable EC key"))?;
            let EcParts {
                curve: their_curve,
                point,
                ..
            } = theirs
                .ec_parts()
                .ok_or_else(|| error("the header's epk is not an EC key"))?;
            if their_curve != curve {
                return Err(error("the header's epk is on another curve than the key"));
            }
            let z = ecdh(curve, private, point)?;
            let agreed = ecdh_key(head, alg, enc, &z)?;
            if alg == "ECDH-ES" {
                Ok(agreed)
            } else {
                aes_unwrap(&agreed, encrypted)
            }
        }
        other => Err(unsupported(other)),
    }
}

fn inflate(data: &[u8]) -> Result<Vec<u8>, SignError> {
    use std::io::Read;
    let mut out = Vec::new();
    flate2::read::DeflateDecoder::new(data)
        .take(MAX_INFLATED as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| error("the plaintext is marked zip: DEF but is not DEFLATE data"))?;
    if out.len() > MAX_INFLATED {
        return Err(error(format!(
            "the compressed plaintext is larger than {} MiB",
            MAX_INFLATED >> 20
        )));
    }
    Ok(out)
}

fn deflate(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    let _ = e.write_all(data);
    e.finish().unwrap_or_default()
}

fn zip_of(head: &Map<String, Value>) -> Result<bool, SignError> {
    match head.get("zip") {
        None => Ok(false),
        Some(Value::String(z)) if z == "DEF" => Ok(true),
        Some(other) => Err(error(format!("zip {other} is not supported (only DEF)"))),
    }
}

/// The plaintext of a token.
pub fn decrypt(jwe: &Jwe, with: With<'_>) -> Result<Vec<u8>, SignError> {
    let head = jwe
        .header()
        .ok_or_else(|| error("the header is not a JSON object"))?;
    let (alg, enc) = (jwe.alg(), jwe.enc());
    let part = |b: &str| b64d(b).unwrap_or_default();
    content_key_len(&enc)?;
    let cek = content_key(&head, &alg, &enc, &part(&jwe.key_b64), with)?;
    let plain = open(
        &enc,
        &cek,
        &part(&jwe.iv_b64),
        jwe.header_b64.as_bytes(),
        &part(&jwe.ciphertext_b64),
        &part(&jwe.tag_b64),
    )?;
    if zip_of(&head)? {
        inflate(&plain)
    } else {
        Ok(plain)
    }
}

/// Where an encryption takes its random bytes from.
type Random<'a> = &'a mut dyn FnMut(&mut [u8]);

fn os_random(out: &mut [u8]) {
    use rand::RngCore;
    rand::rngs::OsRng.fill_bytes(out);
}

/// A token for `plain`. `header` is the protected header's JSON text and
/// names `alg` and `enc`. It is sent without the white space between its
/// tokens and otherwise as written; the algorithm sets the members it needs
/// (`epk`, `p2s`, `p2c`, `iv`, `tag`), each in its old place or at the end.
pub fn encrypt(header: &str, plain: &[u8], with: With<'_>) -> Result<String, SignError> {
    encrypt_from(header, plain, with, &mut os_random)
}

fn encrypt_from(
    header: &str,
    plain: &[u8],
    with: With<'_>,
    random: Random<'_>,
) -> Result<String, SignError> {
    let mut text = crate::jwt::compact(header)
        .map_err(|e| error(format!("the header is not valid JSON: {e}")))?;
    let object = |text: &str| match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(error("the header must be a JSON object")),
    };
    let mut head = object(&text)?;
    // A member the algorithm sets, in the header's text (so the rest stays
    // as it was written) and in its parsed form.
    let set = |text: &mut String, head: &mut Map<String, Value>, n: &str, v: Value| {
        *text = crate::jwt::set_member(text, n, &v.to_string());
        head.insert(n.to_string(), v);
    };
    let name = |head: &Map<String, Value>, n: &str| -> Result<String, SignError> {
        head.get(n)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| error(format!("the header needs \"{n}\"")))
    };
    let (alg, enc) = (name(&head, "alg")?, name(&head, "enc")?);
    let alg = alg.as_str();
    let key_len = content_key_len(&enc)?;
    let mut fresh = |len: usize| {
        let mut b = vec![0u8; len];
        random(&mut b);
        b
    };
    let (cek, encrypted) = match alg {
        "dir" => (secret_of(with, alg)?.to_vec(), Vec::new()),
        "A128KW" | "A192KW" | "A256KW" => {
            let kek = kek_of(with, alg, wrap_len(alg).unwrap_or(0))?;
            let cek = fresh(key_len);
            let wrapped = aes_wrap(kek, &cek)?;
            (cek, wrapped)
        }
        "A128GCMKW" | "A192GCMKW" | "A256GCMKW" => {
            let kek = kek_of(with, alg, wrap_len(alg).unwrap_or(0))?;
            let cek = fresh(key_len);
            let iv = fresh(12);
            let mut wrapped = gcm(kek, &iv, &[], &cek, true)?;
            let tag = wrapped.split_off(wrapped.len().saturating_sub(16));
            set(&mut text, &mut head, "tag", B64.encode(tag).into());
            set(&mut text, &mut head, "iv", B64.encode(iv).into());
            (cek, wrapped)
        }
        a if is_pbes2(a) => {
            let password = secret_of(with, alg)?;
            if head
                .get("p2s")
                .and_then(Value::as_str)
                .and_then(b64d)
                .is_none()
            {
                set(&mut text, &mut head, "p2s", B64.encode(fresh(16)).into());
            }
            if head.get("p2c").and_then(Value::as_u64).is_none() {
                set(&mut text, &mut head, "p2c", DEFAULT_PBES2_ROUNDS.into());
            }
            let salt = header_bytes(&head, "p2s")?;
            let rounds = head.get("p2c").and_then(Value::as_u64).unwrap_or(0);
            let kek = pbes2_key(alg, password, &salt, rounds)?;
            let cek = fresh(key_len);
            let wrapped = aes_wrap(&kek, &cek)?;
            (cek, wrapped)
        }
        a if is_rsa(a) => {
            let cek = fresh(key_len);
            let encrypted = rsa_encrypt(alg, key_of(with, alg)?, &cek)?;
            (cek, encrypted)
        }
        a if is_ecdh(a) => {
            let key = key_of(with, alg)?;
            let EcParts { curve, point, .. } = key
                .ec_parts()
                .ok_or_else(|| error(format!("{alg} takes an EC key")))?;
            // A scalar outside the curve's order is all but impossible;
            // another draw settles it. P-521 has 521 bits in 66 bytes: the
            // other seven are cleared.
            let mut draw = || {
                let mut scalar = fresh(curve.size());
                if curve == Curve::P521 {
                    scalar[0] &= 1;
                }
                scalar
            };
            let mut ephemeral = draw();
            let mut public = ec_public(curve, &ephemeral);
            for _ in 0..8 {
                if public.is_ok() {
                    break;
                }
                ephemeral = draw();
                public = ec_public(curve, &ephemeral);
            }
            let public = public?;
            let (x, y) = public[1..].split_at(curve.size());
            // Written out so the members keep this order whatever order a
            // JSON map has.
            let epk = format!(
                r#"{{"kty":"EC","crv":"{}","x":"{}","y":"{}"}}"#,
                curve.name(),
                B64.encode(x),
                B64.encode(y)
            );
            text = crate::jwt::set_member(&text, "epk", &epk);
            head = object(&text)?;
            let z = ecdh(curve, &ephemeral, point)?;
            let agreed = ecdh_key(&head, alg, &enc, &z)?;
            if alg == "ECDH-ES" {
                (agreed, Vec::new())
            } else {
                let cek = fresh(key_len);
                let wrapped = aes_wrap(&agreed, &cek)?;
                (cek, wrapped)
            }
        }
        other => return Err(unsupported(other)),
    };
    let header_b64 = B64.encode(&text);
    let iv = fresh(iv_len(&enc));
    let body = if zip_of(&head)? {
        deflate(plain)
    } else {
        plain.to_vec()
    };
    let (ciphertext, tag) = seal(&enc, &cek, &iv, header_b64.as_bytes(), &body)?;
    Ok(format!(
        "{header_b64}.{}.{}.{}.{}",
        B64.encode(encrypted),
        B64.encode(iv),
        B64.encode(ciphertext),
        B64.encode(tag)
    ))
}

#[cfg(test)]
#[path = "jwe_tests.rs"]
mod tests;
