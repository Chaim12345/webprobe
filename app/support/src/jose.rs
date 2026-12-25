//! Keys for signing and verifying JSON Web Tokens by hand: RSA, EC and
//! Ed25519 keys read from PEM or JWK, their public parts, and the signature
//! operations over them (ring; the `p521` crate for P-521, which ring does
//! not have). HMAC needs no key object: see [`crate::jwt::hmac_for`].
//!
//! Limits: ring signs with RSA keys of 2048 to 4096 bits. Ed448 is not
//! supported. An encrypted PEM file is read with its password
//! ([`parse_key_with`], `pem_decrypt`).
//!
//! Errors never quote the input: it may be a private key.

use base64::Engine;
use ring::signature as sig;
use serde_json::{Value, json};

use crate::jwt::{SignError, der, der_uint, rsa_spki_der, spki_pem};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
/// id-Ed25519 (RFC 8410).
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const CURVES: &str = "only the P-256, P-384 and P-521 curves are supported";
const KINDS: &str = "only RSA, EC and Ed25519 keys are supported";

/// The curve of an EC key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    pub(crate) fn size(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
            Curve::P521 => 66,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Curve::P256 => "P-256",
            Curve::P384 => "P-384",
            Curve::P521 => "P-521",
        }
    }

    fn oid(self) -> &'static [u8] {
        match self {
            Curve::P256 => OID_P256,
            Curve::P384 => OID_P384,
            Curve::P521 => OID_P521,
        }
    }

    fn of_oid(oid: &[u8]) -> Option<Curve> {
        match oid {
            OID_P256 => Some(Curve::P256),
            OID_P384 => Some(Curve::P384),
            OID_P521 => Some(Curve::P521),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Material {
    /// Modulus and exponent; the PKCS#1 `RSAPrivateKey` when private.
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
        private: Option<Vec<u8>>,
    },
    /// The uncompressed point; the scalar when private.
    Ec {
        curve: Curve,
        point: Vec<u8>,
        private: Option<Vec<u8>>,
    },
    /// The 32 bytes of an Ed25519 public key; the seed when private.
    Ed {
        public: Vec<u8>,
        private: Option<Vec<u8>>,
    },
}

/// An RSA, EC or Ed25519 key, private or public.
#[derive(Clone, PartialEq, Eq)]
pub struct Key(Material);

/// Never prints key material.
impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Key({} {})",
            self.type_name(),
            if self.is_private() {
                "private"
            } else {
                "public"
            }
        )
    }
}

fn unreadable(what: &str) -> SignError {
    SignError(format!("the {what} could not be read"))
}

/// One DER element of tag `tag` at the start of `input`: (body, rest).
pub(crate) fn tlv(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&t, rest) = input.split_first()?;
    if t != tag {
        return None;
    }
    let (&first, mut rest) = rest.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 3 || rest.len() < count {
            return None;
        }
        let len = rest[..count]
            .iter()
            .fold(0usize, |n, &b| (n << 8) | usize::from(b));
        rest = &rest[count..];
        len
    };
    (rest.len() >= len).then(|| rest.split_at(len))
}

/// An unsigned integer without its leading zeros.
fn trimmed(b: &[u8]) -> Vec<u8> {
    b.iter().copied().skip_while(|&x| x == 0).collect()
}

/// `b` as exactly `size` bytes (leading zeros added or removed).
fn fixed(b: &[u8], size: usize) -> Option<Vec<u8>> {
    let b = trimmed(b);
    let pad = size.checked_sub(b.len())?;
    let mut out = vec![0; pad];
    out.extend(b);
    Some(out)
}

/// (n, e) of a PKCS#1 `RSAPublicKey` or, after the version, `RSAPrivateKey`.
fn pkcs1_numbers(der: &[u8], private: bool) -> Option<(Vec<u8>, Vec<u8>)> {
    let (mut body, _) = tlv(der, 0x30)?;
    if private {
        body = tlv(body, 0x02)?.1;
    }
    let (n, body) = tlv(body, 0x02)?;
    let (e, _) = tlv(body, 0x02)?;
    Some((trimmed(n), trimmed(e)))
}

fn rsa_private(pkcs1: Vec<u8>) -> Option<Key> {
    let (n, e) = pkcs1_numbers(&pkcs1, true)?;
    Some(Key(Material::Rsa {
        n,
        e,
        private: Some(pkcs1),
    }))
}

/// A SEC1 `ECPrivateKey`; `curve` is the one an outer PKCS#8 named.
fn sec1(der: &[u8], curve: Option<Curve>) -> Result<Key, SignError> {
    let bad = || unreadable("EC private key");
    let (body, _) = tlv(der, 0x30).ok_or_else(bad)?;
    let (_, body) = tlv(body, 0x02).ok_or_else(bad)?;
    let (d, mut body) = tlv(body, 0x04).ok_or_else(bad)?;
    let mut named = curve;
    if let Some((params, rest)) = tlv(body, 0xa0) {
        named = tlv(params, 0x06).and_then(|(oid, _)| Curve::of_oid(oid));
        body = rest;
    }
    let curve = named.ok_or(CURVES)?;
    let point = tlv(body, 0xa1)
        .and_then(|(wrapped, _)| tlv(wrapped, 0x03))
        .and_then(|(bits, _)| bits.split_first())
        .map(|(_, point)| point.to_vec())
        .ok_or("the EC private key has no public point")?;
    let d = fixed(d, curve.size()).ok_or_else(bad)?;
    Ok(Key(Material::Ec {
        curve,
        point,
        private: Some(d),
    }))
}

/// An algorithm identifier: its OID, the curve parameter of an EC one, and
/// what follows the identifier.
type Algorithm<'a> = (&'a [u8], Option<&'a [u8]>, &'a [u8]);

/// The algorithm identifier's OID and, for EC, its curve parameter.
fn algorithm(body: &[u8]) -> Option<Algorithm<'_>> {
    let (alg, rest) = tlv(body, 0x30)?;
    let (oid, params) = tlv(alg, 0x06)?;
    Some((oid, tlv(params, 0x06).map(|(c, _)| c), rest))
}

fn pkcs8(der: &[u8]) -> Result<Key, SignError> {
    let bad = || unreadable("private key");
    let (body, _) = tlv(der, 0x30).ok_or_else(bad)?;
    let (_, body) = tlv(body, 0x02).ok_or_else(bad)?;
    let (oid, curve, body) = algorithm(body).ok_or_else(bad)?;
    let (inner, _) = tlv(body, 0x04).ok_or_else(bad)?;
    match oid {
        OID_RSA => rsa_private(inner.to_vec()).ok_or_else(bad),
        OID_EC => {
            let curve = curve.and_then(Curve::of_oid).ok_or(CURVES)?;
            sec1(inner, Some(curve))
        }
        // RFC 8410: the seed, as an OCTET STRING inside the OCTET STRING.
        OID_ED25519 => {
            let (seed, _) = tlv(inner, 0x04).ok_or_else(bad)?;
            ed25519(None, Some(seed))
        }
        _ => Err(KINDS.into()),
    }
}

/// An Ed25519 key from its public bytes, its seed, or both; both must
/// belong together.
fn ed25519(public: Option<&[u8]>, seed: Option<&[u8]>) -> Result<Key, SignError> {
    use sig::KeyPair;
    let bad = || unreadable("Ed25519 key");
    let of_seed = match seed {
        Some(seed) => {
            let pair = sig::Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| bad())?;
            Some(pair.public_key().as_ref().to_vec())
        }
        None => None,
    };
    let public = match (public, of_seed) {
        (Some(given), Some(made)) if given != made.as_slice() => {
            return Err("the Ed25519 public key does not belong to the private key".into());
        }
        (_, Some(made)) => made,
        (Some(given), None) if given.len() == 32 => given.to_vec(),
        _ => return Err(bad()),
    };
    Ok(Key(Material::Ed {
        public,
        private: seed.map(<[u8]>::to_vec),
    }))
}

fn spki(der: &[u8]) -> Result<Key, SignError> {
    let bad = || unreadable("public key");
    let (body, _) = tlv(der, 0x30).ok_or_else(bad)?;
    let (oid, curve, body) = algorithm(body).ok_or_else(bad)?;
    let (bits, _) = tlv(body, 0x03).ok_or_else(bad)?;
    let (_, key) = bits.split_first().ok_or_else(bad)?;
    match oid {
        OID_RSA => {
            let (n, e) = pkcs1_numbers(key, false).ok_or_else(bad)?;
            Ok(Key(Material::Rsa {
                n,
                e,
                private: None,
            }))
        }
        OID_EC => Ok(Key(Material::Ec {
            curve: curve.and_then(Curve::of_oid).ok_or(CURVES)?,
            point: key.to_vec(),
            private: None,
        })),
        OID_ED25519 => ed25519(Some(key), None),
        _ => Err(KINDS.into()),
    }
}

/// A PEM block: its label, the header lines some old files have between
/// the label and the Base64 (RFC 1421), and what the Base64 holds.
pub(crate) struct Pem<'a> {
    pub label: &'a str,
    pub headers: Vec<(&'a str, &'a str)>,
    pub der: Vec<u8>,
}

/// The first PEM block that is not curve parameters.
fn pem_block(text: &str) -> Option<Pem<'_>> {
    let mut lines = text.lines().map(str::trim);
    while let Some(line) = lines.next() {
        let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        else {
            continue;
        };
        let mut headers = Vec::new();
        let mut body = String::new();
        for line in lines.by_ref().take_while(|l| !l.starts_with("-----END ")) {
            match line.split_once(':') {
                Some((name, value)) => headers.push((name.trim(), value.trim())),
                None => body.push_str(line),
            }
        }
        if label != "EC PARAMETERS" {
            return Some(Pem {
                label,
                headers,
                der: crate::util::b64_decode(&body).ok()?,
            });
        }
    }
    None
}

fn jwk_bytes(jwk: &Value, name: &str) -> Option<Vec<u8>> {
    B64.decode(jwk.get(name)?.as_str()?.trim_end_matches('='))
        .ok()
}

/// A JWK, or the first RSA or EC key of a JWK Set.
fn jwk(value: &Value) -> Result<Key, SignError> {
    if let Some(keys) = value.get("keys").and_then(Value::as_array) {
        return keys
            .iter()
            .find_map(|k| jwk(k).ok())
            .ok_or_else(|| "the JWK set holds no RSA, EC or Ed25519 key".into());
    }
    let bad = || unreadable("JWK");
    match value.get("kty").and_then(Value::as_str) {
        Some("RSA") => {
            let n = jwk_bytes(value, "n").ok_or_else(bad)?;
            let e = jwk_bytes(value, "e").ok_or_else(bad)?;
            let private = if value.get("d").is_some() {
                let mut body = der_uint(&[0]);
                for name in ["n", "e", "d", "p", "q", "dp", "dq", "qi"] {
                    let part = jwk_bytes(value, name)
                        .ok_or("a private RSA JWK needs n, e, d, p, q, dp, dq and qi")?;
                    body.extend(der_uint(&part));
                }
                Some(der(0x30, &body))
            } else {
                None
            };
            Ok(Key(Material::Rsa {
                n: trimmed(&n),
                e: trimmed(&e),
                private,
            }))
        }
        Some("EC") => {
            let curve = match value.get("crv").and_then(Value::as_str) {
                Some("P-256") => Curve::P256,
                Some("P-384") => Curve::P384,
                Some("P-521") => Curve::P521,
                _ => return Err(CURVES.into()),
            };
            let size = curve.size();
            let part = |name| jwk_bytes(value, name).and_then(|b| fixed(&b, size));
            let mut point = vec![4];
            point.extend(part("x").ok_or_else(bad)?);
            point.extend(part("y").ok_or_else(bad)?);
            let private = match value.get("d") {
                Some(_) => Some(part("d").ok_or_else(bad)?),
                None => None,
            };
            Ok(Key(Material::Ec {
                curve,
                point,
                private,
            }))
        }
        // RFC 8037.
        Some("OKP") => {
            if value.get("crv").and_then(Value::as_str) != Some("Ed25519") {
                return Err("of the OKP keys only Ed25519 is supported".into());
            }
            let public = jwk_bytes(value, "x").ok_or_else(bad)?;
            let seed = match value.get("d") {
                Some(_) => Some(jwk_bytes(value, "d").ok_or_else(bad)?),
                None => None,
            };
            ed25519(Some(&public), seed.as_deref())
        }
        _ => Err(KINDS.into()),
    }
}

/// An RSA, EC or Ed25519 key from PEM (PKCS#8, PKCS#1, SEC1,
/// SubjectPublicKeyInfo) or JWK text. An encrypted PEM block is refused
/// with [`NEEDS_PASSWORD`]: read it with [`parse_key_with`].
pub fn parse_key(text: &str) -> Result<Key, SignError> {
    parse_key_with(text, None)
}

/// What [`parse_key`] says of an encrypted PEM block.
pub const NEEDS_PASSWORD: &str = "the key is encrypted: give its password";

/// Whether `text` is a PEM block that needs a password.
pub fn is_encrypted(text: &str) -> bool {
    pem_block(text.trim()).is_some_and(|pem| crate::pem_decrypt::is_encrypted(&pem))
}

/// `text` as it is kept: an encrypted PEM block decrypted with `password`
/// and written as a plain one, anything else as it is.
pub fn decrypted(text: &str, password: Option<&str>) -> Result<String, SignError> {
    let Some(pem) = pem_block(text.trim()).filter(crate::pem_decrypt::is_encrypted) else {
        return Ok(text.to_string());
    };
    let password = password.filter(|p| !p.is_empty()).ok_or(NEEDS_PASSWORD)?;
    let (label, der) = crate::pem_decrypt::open(&pem, password)?;
    // Refuse what does not hold a key: a wrong password can leave padding
    // that looks right.
    let plain = spki_pem(&der).replace("PUBLIC KEY", &label);
    parse_key(&plain).map_err(|_| crate::pem_decrypt::wrong_password())?;
    Ok(plain)
}

/// [`parse_key`], with the password of an encrypted PEM block (PKCS#8
/// `ENCRYPTED PRIVATE KEY`, or the older `Proc-Type: 4,ENCRYPTED`).
pub fn parse_key_with(text: &str, password: Option<&str>) -> Result<Key, SignError> {
    let text = text.trim();
    if text.starts_with('{') {
        let value: Value = serde_json::from_str(text).map_err(|_| unreadable("JWK"))?;
        return jwk(&value);
    }
    let pem = pem_block(text).ok_or("not a PEM block or a JWK")?;
    if crate::pem_decrypt::is_encrypted(&pem) {
        return parse_key(&decrypted(text, password)?);
    }
    let (label, der) = (pem.label, pem.der);
    match label {
        "PRIVATE KEY" => pkcs8(&der),
        "RSA PRIVATE KEY" => rsa_private(der).ok_or_else(|| unreadable("RSA private key")),
        "EC PRIVATE KEY" => sec1(&der, None),
        "PUBLIC KEY" => spki(&der),
        "RSA PUBLIC KEY" => {
            let (n, e) = pkcs1_numbers(&der, false).ok_or_else(|| unreadable("RSA public key"))?;
            Ok(Key(Material::Rsa {
                n,
                e,
                private: None,
            }))
        }
        _ => Err("unsupported PEM block".into()),
    }
}

/// An EC key taken apart: the uncompressed public point, and the private
/// scalar when the key has one.
pub(crate) struct EcParts<'a> {
    pub curve: Curve,
    pub point: &'a [u8],
    pub private: Option<&'a [u8]>,
}

/// The key types [`generate`] makes.
pub const GENERATED: &[&str] = &["RSA 2048", "EC P-256", "EC P-384", "EC P-521", "Ed25519"];

fn private_pem(pkcs8: &[u8]) -> String {
    crate::jwt::spki_pem(pkcs8).replace("PUBLIC KEY", "PRIVATE KEY")
}

/// A new private key of one of the [`GENERATED`] types, as PKCS#8 PEM.
pub fn generate(kind: &str) -> Result<String, SignError> {
    let rng = ring::rand::SystemRandom::new();
    let ec = |alg| {
        sig::EcdsaKeyPair::generate_pkcs8(alg, &rng)
            .map(|doc| private_pem(doc.as_ref()))
            .map_err(|_| SignError::from("the EC key could not be generated"))
    };
    match kind {
        "RSA 2048" => {
            use rsa::pkcs8::EncodePrivateKey;
            let key = rsa::PrivateKey::new(&mut crate::tls::OsRandom, 2048)
                .map_err(|e| SignError(format!("the RSA key could not be generated: {e}")))?;
            let der = key
                .to_pkcs8_der()
                .map_err(|e| SignError(format!("the RSA key could not be encoded: {e}")))?;
            Ok(private_pem(der.as_bytes()))
        }
        "EC P-256" => ec(&sig::ECDSA_P256_SHA256_FIXED_SIGNING),
        "EC P-384" => ec(&sig::ECDSA_P384_SHA384_FIXED_SIGNING),
        "EC P-521" => {
            use ring::rand::SecureRandom;
            // A scalar below the order: 521 bits at random until one fits.
            let mut d = [0u8; 66];
            let secret = loop {
                rng.fill(&mut d)
                    .map_err(|_| SignError::from("the EC key could not be generated"))?;
                d[0] &= 1;
                if let Ok(secret) = p521::SecretKey::from_slice(&d) {
                    break secret;
                }
            };
            let point = secret.public_key().to_sec1_bytes();
            let mut bits = vec![0];
            bits.extend_from_slice(&point);
            // RFC 5915 ECPrivateKey inside RFC 5958 PKCS#8.
            let sec1 = der(
                0x30,
                &[der_uint(&[1]), der(0x04, &d), der(0xa1, &der(0x03, &bits))].concat(),
            );
            let alg = der(0x30, &[der(0x06, OID_EC), der(0x06, OID_P521)].concat());
            Ok(private_pem(&der(
                0x30,
                &[der_uint(&[0]), alg, der(0x04, &sec1)].concat(),
            )))
        }
        "Ed25519" => {
            use ring::rand::SecureRandom;
            let mut seed = [0u8; 32];
            rng.fill(&mut seed)
                .map_err(|_| SignError::from("the Ed25519 key could not be generated"))?;
            // RFC 8410, section 7.
            let alg = der(0x30, &der(0x06, OID_ED25519));
            Ok(private_pem(&der(
                0x30,
                &[der_uint(&[0]), alg, der(0x04, &der(0x04, &seed))].concat(),
            )))
        }
        other => Err(SignError(format!(
            "no key of type {other:?} can be generated"
        ))),
    }
}

impl Key {
    pub fn is_private(&self) -> bool {
        match &self.0 {
            Material::Rsa { private, .. }
            | Material::Ec { private, .. }
            | Material::Ed { private, .. } => private.is_some(),
        }
    }

    /// "RSA", "EC P-256", "EC P-384", "EC P-521" or "Ed25519".
    pub fn type_name(&self) -> &'static str {
        match &self.0 {
            Material::Rsa { .. } => "RSA",
            Material::Ec {
                curve: Curve::P256, ..
            } => "EC P-256",
            Material::Ec {
                curve: Curve::P384, ..
            } => "EC P-384",
            Material::Ec {
                curve: Curve::P521, ..
            } => "EC P-521",
            Material::Ed { .. } => "Ed25519",
        }
    }

    /// The JWS algorithms this key works with.
    pub fn algorithms(&self) -> &'static [&'static str] {
        match &self.0 {
            Material::Rsa { .. } => &["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"],
            Material::Ec {
                curve: Curve::P256, ..
            } => &["ES256"],
            Material::Ec {
                curve: Curve::P384, ..
            } => &["ES384"],
            Material::Ec {
                curve: Curve::P521, ..
            } => &["ES512"],
            Material::Ed { .. } => &["EdDSA"],
        }
    }

    fn fits(&self, alg: &str) -> Result<(), SignError> {
        if self.algorithms().contains(&alg) {
            Ok(())
        } else {
            Err(SignError(format!(
                "an {} key cannot be used with {alg}",
                self.type_name()
            )))
        }
    }

    /// The JWS signature over `data`.
    pub fn sign(&self, alg: &str, data: &[u8]) -> Result<Vec<u8>, SignError> {
        self.fits(alg)?;
        let rng = ring::rand::SystemRandom::new();
        let no_private = || SignError::from("a private key is needed to sign");
        match &self.0 {
            Material::Rsa { private, .. } => {
                let padding: &'static dyn sig::RsaEncoding = match alg {
                    "RS256" => &sig::RSA_PKCS1_SHA256,
                    "RS384" => &sig::RSA_PKCS1_SHA384,
                    "RS512" => &sig::RSA_PKCS1_SHA512,
                    "PS256" => &sig::RSA_PSS_SHA256,
                    "PS384" => &sig::RSA_PSS_SHA384,
                    _ => &sig::RSA_PSS_SHA512,
                };
                let key = sig::RsaKeyPair::from_der(private.as_ref().ok_or_else(no_private)?)
                    .map_err(|e| SignError(format!("the RSA private key was refused: {e}")))?;
                let mut out = vec![0; key.public().modulus_len()];
                key.sign(padding, &rng, data, &mut out)
                    .map_err(|_| SignError::from("RSA signing failed"))?;
                Ok(out)
            }
            Material::Ec {
                curve: Curve::P521,
                private,
                ..
            } => {
                use p521::ecdsa::signature::Signer;
                let d = private.as_ref().ok_or_else(no_private)?;
                let key = p521::ecdsa::SigningKey::from_slice(d)
                    .map_err(|_| SignError::from("the EC private key was refused"))?;
                let signature: p521::ecdsa::Signature = key
                    .try_sign(data)
                    .map_err(|_| SignError::from("ECDSA signing failed"))?;
                Ok(signature.to_bytes().to_vec())
            }
            Material::Ed { public, private } => {
                let seed = private.as_ref().ok_or_else(no_private)?;
                let key = sig::Ed25519KeyPair::from_seed_and_public_key(seed, public)
                    .map_err(|e| SignError(format!("the Ed25519 private key was refused: {e}")))?;
                Ok(key.sign(data).as_ref().to_vec())
            }
            Material::Ec {
                curve,
                point,
                private,
            } => {
                let signing = match curve {
                    Curve::P256 => &sig::ECDSA_P256_SHA256_FIXED_SIGNING,
                    _ => &sig::ECDSA_P384_SHA384_FIXED_SIGNING,
                };
                let d = private.as_ref().ok_or_else(no_private)?;
                let key =
                    sig::EcdsaKeyPair::from_private_key_and_public_key(signing, d, point, &rng)
                        .map_err(|e| SignError(format!("the EC private key was refused: {e}")))?;
                key.sign(&rng, data)
                    .map(|s| s.as_ref().to_vec())
                    .map_err(|_| SignError::from("ECDSA signing failed"))
            }
        }
    }

    /// Whether `signature` is this key's over `data`. `Err` when the
    /// algorithm does not fit the key.
    pub fn verify(&self, alg: &str, data: &[u8], signature: &[u8]) -> Result<bool, SignError> {
        self.fits(alg)?;
        Ok(match &self.0 {
            Material::Rsa { n, e, .. } => {
                // The 1024-bit floor: a short key is a finding worth checking.
                let params: &'static sig::RsaParameters = match alg {
                    "RS256" => &sig::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                    "RS384" => &sig::RSA_PKCS1_2048_8192_SHA384,
                    "RS512" => &sig::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
                    "PS256" => &sig::RSA_PSS_2048_8192_SHA256,
                    "PS384" => &sig::RSA_PSS_2048_8192_SHA384,
                    _ => &sig::RSA_PSS_2048_8192_SHA512,
                };
                sig::RsaPublicKeyComponents {
                    n: n.as_slice(),
                    e: e.as_slice(),
                }
                .verify(params, data, signature)
                .is_ok()
            }
            Material::Ec {
                curve: Curve::P521,
                point,
                ..
            } => {
                use p521::ecdsa::signature::Verifier;
                match (
                    p521::ecdsa::VerifyingKey::from_sec1_bytes(point),
                    p521::ecdsa::Signature::from_slice(signature),
                ) {
                    (Ok(key), Ok(signature)) => key.verify(data, &signature).is_ok(),
                    _ => false,
                }
            }
            Material::Ed { public, .. } => {
                sig::UnparsedPublicKey::new(&sig::ED25519, public.as_slice())
                    .verify(data, signature)
                    .is_ok()
            }
            Material::Ec { curve, point, .. } => {
                let params: &'static sig::EcdsaVerificationAlgorithm = match curve {
                    Curve::P256 => &sig::ECDSA_P256_SHA256_FIXED,
                    _ => &sig::ECDSA_P384_SHA384_FIXED,
                };
                sig::UnparsedPublicKey::new(params, point.as_slice())
                    .verify(data, signature)
                    .is_ok()
            }
        })
    }

    /// The JWE key management algorithms this key works with.
    pub fn encryption_algorithms(&self) -> &'static [&'static str] {
        match &self.0 {
            Material::Rsa { .. } => &[
                "RSA-OAEP",
                "RSA-OAEP-256",
                "RSA-OAEP-384",
                "RSA-OAEP-512",
                "RSA1_5",
            ],
            Material::Ec { .. } => &[
                "ECDH-ES",
                "ECDH-ES+A128KW",
                "ECDH-ES+A192KW",
                "ECDH-ES+A256KW",
            ],
            // Signing only: X25519 would be a key of its own (RFC 8037).
            Material::Ed { .. } => &[],
        }
    }

    /// The PKCS#1 `RSAPrivateKey` of a private RSA key.
    pub(crate) fn rsa_private_der(&self) -> Option<&[u8]> {
        match &self.0 {
            Material::Rsa { private, .. } => private.as_deref(),
            Material::Ec { .. } | Material::Ed { .. } => None,
        }
    }

    /// The PKCS#1 `RSAPublicKey` of an RSA key.
    pub(crate) fn rsa_public_pkcs1_der(&self) -> Option<Vec<u8>> {
        match &self.0 {
            Material::Rsa { n, e, .. } => Some(der(0x30, &[der_uint(n), der_uint(e)].concat())),
            Material::Ec { .. } | Material::Ed { .. } => None,
        }
    }

    /// The parts of an EC key.
    pub(crate) fn ec_parts(&self) -> Option<EcParts<'_>> {
        match &self.0 {
            Material::Ec {
                curve,
                point,
                private,
            } => Some(EcParts {
                curve: *curve,
                point,
                private: private.as_deref(),
            }),
            Material::Rsa { .. } | Material::Ed { .. } => None,
        }
    }

    /// The public key as a JWK.
    pub fn public_jwk(&self) -> Value {
        match &self.0 {
            Material::Rsa { n, e, .. } => {
                json!({"kty": "RSA", "n": B64.encode(n), "e": B64.encode(e)})
            }
            Material::Ec { curve, point, .. } => {
                let size = curve.size();
                let x = point.get(1..1 + size).unwrap_or_default();
                let y = point.get(1 + size..).unwrap_or_default();
                json!({"kty": "EC", "crv": curve.name(), "x": B64.encode(x), "y": B64.encode(y)})
            }
            Material::Ed { public, .. } => {
                json!({"kty": "OKP", "crv": "Ed25519", "x": B64.encode(public)})
            }
        }
    }

    /// The SubjectPublicKeyInfo DER of the public key.
    pub fn public_der(&self) -> Vec<u8> {
        match &self.0 {
            Material::Rsa { n, e, .. } => rsa_spki_der(n, e),
            Material::Ec { curve, point, .. } => {
                let alg = [der(0x06, OID_EC), der(0x06, curve.oid())].concat();
                let mut bits = vec![0];
                bits.extend_from_slice(point);
                der(0x30, &[der(0x30, &alg), der(0x03, &bits)].concat())
            }
            Material::Ed { public, .. } => {
                let mut bits = vec![0];
                bits.extend_from_slice(public);
                let alg = der(0x30, &der(0x06, OID_ED25519));
                der(0x30, &[alg, der(0x03, &bits)].concat())
            }
        }
    }

    /// The public key as a `PUBLIC KEY` PEM block.
    pub fn public_pem(&self) -> String {
        spki_pem(&self.public_der())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixed vectors. The EC private scalar is 1, so the public point is the
    // curve's generator: no secret of anyone's. The ES signatures and the
    // DER below were made with Python's cryptography package; the RS256 and
    // PS256 signatures with it and WebProbe's own test key.
    const ES256_INPUT: &str = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhIn0";
    const ES256_SIG: &str =
        "PhmxAfSHCEISFVDm2qMZk6yHlUXDUk2vGXUtgDyE8-kejfola11J5okxtOodB3NDt1tfXTMlkU86xn0rrbqv5A";
    const ES384_INPUT: &str = "eyJhbGciOiJFUzM4NCJ9.eyJzdWIiOiJhIn0";
    const ES384_SIG: &str = "OiogRvIqMTC8jbbWYvmDDR5e9LyarA0LD8bbiAq3YasfnTWYz-diGuXYikC3bM6ELVDHvfVV1vOq5KZUKSG1eyqYUitNN46aVEAQIYLN-g9i4laAUwOqwb9k4stL7mlT";
    const SEC1_256: &str = "MHcCAQEEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABoAoGCCqGSM49AwEHoUQDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q==";
    const PKCS8_256: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGhRANCAARrF9Hy4SxCR/i85uVjpEDydwN9gS3rM6D0oTlF2JjClk/jQuL+Gn+bjufrSnwPnhYrzjNXazFezsu2QGg3v1H1";
    const SPKI_256: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q==";
    const SEC1_384: &str = "MIGkAgEBBDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGgBwYFK4EEACKhZANiAASqh8oivosFN46xxx7zIK10bh07Younm5hZ90HgglQqOFUC8l2/VSlsOlReOHJ2Crc2F95KliYsb12emL+Sktwp+PQdvSiaFHzp2jETtfC4wApgsc4dfoGdekMdfJDqDl8=";
    const SPKI_384: &str = "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEqofKIr6LBTeOscce8yCtdG4dO2KLp5uYWfdB4IJUKjhVAvJdv1UpbDpUXjhydgq3NhfeSpYmLG9dnpi/kpLcKfj0Hb0omhR86doxE7XwuMAKYLHOHX6BnXpDHXyQ6g5f";

    fn pem(label: &str, body: &str) -> String {
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    }

    fn jwk_256() -> String {
        json!({"kty": "EC", "crv": "P-256", "x": "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY", "y": "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU", "d": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"})
            .to_string()
    }

    #[test]
    fn ec_keys_read_from_sec1_pkcs8_jwk_and_spki_are_the_same_key() {
        let sec1 = parse_key(&pem("EC PRIVATE KEY", SEC1_256)).unwrap();
        // openssl writes the curve parameters as a block of their own first.
        let with_params = format!(
            "{}{}",
            pem("EC PARAMETERS", "BggqhkjOPQMBBw=="),
            pem("EC PRIVATE KEY", SEC1_256)
        );
        assert_eq!(parse_key(&with_params).unwrap(), sec1);
        assert_eq!(parse_key(&pem("PRIVATE KEY", PKCS8_256)).unwrap(), sec1);
        assert_eq!(parse_key(&jwk_256()).unwrap(), sec1);
        let public = parse_key(&pem("PUBLIC KEY", SPKI_256)).unwrap();
        assert!(!public.is_private());
        assert_eq!(public.public_jwk(), sec1.public_jwk());
        assert_eq!(crate::util::b64_encode(&sec1.public_der()), SPKI_256);
    }

    #[test]
    fn es_signatures_from_another_library_verify_and_our_own_do_too() {
        for (alg, sec1, spki, input, their) in [
            ("ES256", SEC1_256, SPKI_256, ES256_INPUT, ES256_SIG),
            ("ES384", SEC1_384, SPKI_384, ES384_INPUT, ES384_SIG),
        ] {
            let private = parse_key(&pem("EC PRIVATE KEY", sec1)).unwrap();
            let public = parse_key(&pem("PUBLIC KEY", spki)).unwrap();
            let their = B64.decode(their).unwrap();
            assert!(
                public.verify(alg, input.as_bytes(), &their).unwrap(),
                "{alg}"
            );
            assert!(!public.verify(alg, b"other", &their).unwrap(), "{alg}");
            let ours = private.sign(alg, input.as_bytes()).unwrap();
            assert!(
                public.verify(alg, input.as_bytes(), &ours).unwrap(),
                "{alg}"
            );
            assert!(public.sign(alg, b"x").is_err(), "a public key cannot sign");
        }
    }

    #[test]
    fn rsa_signatures_match_fixed_vectors_from_another_library() {
        let pem = pem("RSA PRIVATE KEY", crate::jwt::test_rsa_key_b64());
        let key = parse_key(&pem).unwrap();
        let input = b"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhIn0";
        let got = key.sign("RS256", input).unwrap();
        assert_eq!(
            B64.encode(&got),
            "JK8DBnFjXHeXKXUG8t5VfjpnkaMgSWWYhxYaj80rl9pbisuaoj9mBizDlzXYK0VDgjH1-dS3ArY8rg7DEo0atUVGdzXJvjS8hBpYlJ23X0eDZVrn06Xdbkf9_Y3NyTZU9j8XvpaZoBDhlRgtl9Z7pHfZPyjRWrHbtm3_IFQBvkQZxJn7ETw0pbpyJG-RzlggKqphZHWxU4ftKvkOMcA486YG3l0sCX3D1dLPES0dRnwzkhy4Mq7EDPaUZ5r3FNKonSytfQrcfk9Tpu_7T8lHviUloDcnk7bQJzboip0eersyL2iWelYJsMmSB_OC9otzAuNI8VDigy7-U3Qy0TlXcA"
        );
        assert!(key.verify("RS256", input, &got).unwrap());
        let pss = B64.decode("GsNqeLW-ZhYIeprVNorDoOwR2u8n4qy7_59Du-CYT5_5AyRUZvPxKexasqDU2e_0c0nIqYCM312c2UxEGq6XYCLax0RBMBRmDC5dMKACccG7-eSc_dt09NlX3lC4sEfmFSB9qKk9JlkE30FCZ7qGWrNDpq9aEWz-5czEbbBzj0QGKeIpQMl6fS95MOdS99pK4KbOzpORKwgq6jDCLTwYPt9ytAYm-dTICQjbZLN9hHhIwK2053gNXeJQntl5r0oPoKwJ65-TnDxlzB003dTZSV_pJF6NTJZriHn2Ym6VBFP8DbQxRY6I7ExgVXMWC7iSs-iMm6UeLcmn1WT6pB8gTQ").unwrap();
        let pinput = b"eyJhbGciOiJQUzI1NiJ9.eyJzdWIiOiJhIn0";
        assert!(key.verify("PS256", pinput, &pss).unwrap());
        assert!(!key.verify("PS256", input, &pss).unwrap());
        assert!(
            key.sign("ES256", input).is_err(),
            "an RSA key is not an EC key"
        );
        assert!(
            key.public_pem()
                .starts_with("-----BEGIN PUBLIC KEY-----\nMIIBIjAN")
        );
        // The same key as a public JWK verifies what the private one signed.
        let public = parse_key(&key.public_jwk().to_string()).unwrap();
        assert!(public.verify("RS256", input, &got).unwrap());
    }

    #[test]
    fn a_generated_key_is_private_and_signs_what_its_public_half_verifies() {
        for (&kind, alg) in GENERATED
            .iter()
            .zip(["PS256", "ES256", "ES384", "ES512", "EdDSA"])
        {
            let pem = generate(kind).unwrap();
            let key = parse_key(&pem).unwrap();
            assert!(key.is_private(), "{kind}");
            assert_eq!(key.type_name(), kind.trim_end_matches(" 2048"));
            let signature = key.sign(alg, b"data").unwrap();
            let public = parse_key(&key.public_pem()).unwrap();
            assert!(!public.is_private());
            assert!(public.verify(alg, b"data", &signature).unwrap(), "{kind}");
            assert_ne!(generate(kind).unwrap(), pem, "{kind}");
        }
        assert!(generate("EC P-224").is_err());
    }

    /// The examples of RFC 7515, 7914, 8037 and 8410, as
    /// `scripts/jose-key-rfc-vectors.py` cut them out.
    fn rfc() -> Value {
        serde_json::from_str(include_str!("jose_rfc_vectors.json")).unwrap()
    }

    /// A PEM block of a fixture file, which holds label and Base64 apart.
    fn armoured(key: &Value) -> String {
        let headers: String = key["headers"]
            .as_array()
            .map(|lines| {
                lines
                    .iter()
                    .map(|l| format!("{}\n", l.as_str().unwrap()))
                    .collect::<String>()
                    + "\n"
            })
            .unwrap_or_default();
        let label = key["label"].as_str().unwrap();
        format!(
            "-----BEGIN {label}-----\n{headers}{}\n-----END {label}-----\n",
            key["base64"].as_str().unwrap()
        )
    }

    fn parts(jws: &str) -> (&str, Vec<u8>) {
        let (input, signature) = jws.rsplit_once('.').unwrap();
        (input, B64.decode(signature).unwrap())
    }

    /// RFC 7515, appendix A.4: the ES512 example.
    #[test]
    fn the_es512_example_of_rfc_7515_verifies_and_its_key_signs() {
        let v = &rfc()["rfc7515_a4"];
        let key = parse_key(&v["jwk"].to_string()).unwrap();
        assert_eq!(key.type_name(), "EC P-521");
        assert_eq!(key.algorithms(), ["ES512"]);
        let (input, signature) = parts(v["jws"].as_str().unwrap());
        assert_eq!(signature.len(), 132);
        let public = parse_key(&key.public_jwk().to_string()).unwrap();
        assert!(!public.is_private());
        assert!(
            public
                .verify("ES512", input.as_bytes(), &signature)
                .unwrap()
        );
        assert!(!public.verify("ES512", b"other", &signature).unwrap());
        let ours = key.sign("ES512", input.as_bytes()).unwrap();
        assert!(public.verify("ES512", input.as_bytes(), &ours).unwrap());
        assert!(key.sign("ES256", b"x").is_err() && public.sign("ES512", b"x").is_err());
        // The public key written as PEM and read back is the same key.
        assert_eq!(
            parse_key(&key.public_pem()).unwrap().public_jwk(),
            key.public_jwk()
        );
        // A signature of the wrong length is no signature, not an error.
        assert!(
            !public
                .verify("ES512", input.as_bytes(), &signature[..131])
                .unwrap()
        );
    }

    /// RFC 8037, appendix A.1 to A.5: Ed25519 signs the same bytes every
    /// time, so the signature must be the RFC's.
    #[test]
    fn the_ed25519_example_of_rfc_8037_gives_the_rfcs_signature() {
        let v = &rfc()["rfc8037"];
        let key = parse_key(&v["a1_private_jwk"].to_string()).unwrap();
        assert_eq!(key.type_name(), "Ed25519");
        assert_eq!(key.algorithms(), ["EdDSA"]);
        assert!(key.encryption_algorithms().is_empty());
        assert_eq!(key.public_jwk(), v["a2_public_jwk"]);
        let (input, signature) = parts(v["a4_jws"].as_str().unwrap());
        assert_eq!(key.sign("EdDSA", input.as_bytes()).unwrap(), signature);
        let public = parse_key(&v["a2_public_jwk"].to_string()).unwrap();
        assert!(
            public
                .verify("EdDSA", input.as_bytes(), &signature)
                .unwrap()
        );
        assert!(!public.verify("EdDSA", b"other", &signature).unwrap());
        assert!(public.sign("EdDSA", b"x").is_err());
        // A public part that is another key's is refused.
        let mut mixed = v["a1_private_jwk"].clone();
        mixed["x"] = json!("Gb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE");
        assert!(parse_key(&mixed.to_string()).is_err());
        let x448 = json!({"kty": "OKP", "crv": "Ed448", "x": "AA"});
        assert!(parse_key(&x448.to_string()).is_err());
    }

    /// RFC 8410, section 10: the PEM forms of one Ed25519 key.
    #[test]
    fn the_ed25519_pem_examples_of_rfc_8410_are_one_key() {
        let v = &rfc()["rfc8410"];
        let public = parse_key(&armoured(&v["public"])).unwrap();
        let private = parse_key(&armoured(&v["private"])).unwrap();
        let with_public = parse_key(&armoured(&v["private_with_public"])).unwrap();
        assert!(private.is_private() && !public.is_private());
        assert_eq!(private, with_public);
        assert_eq!(private.public_jwk(), public.public_jwk());
        // Written again, the public key is the RFC's block.
        assert_eq!(
            crate::util::b64_encode(&private.public_der()),
            v["public"]["base64"].as_str().unwrap()
        );
        let signature = private.sign("EdDSA", b"data").unwrap();
        assert!(public.verify("EdDSA", b"data", &signature).unwrap());
    }

    /// RFC 7914, section 13: a PKCS#8 key under scrypt and AES-256-CBC.
    /// The RFC does not print the key inside; that it is a key whose public
    /// point belongs to its private scalar is what a right decryption shows.
    #[test]
    fn the_encrypted_key_of_rfc_7914_opens_with_its_password() {
        let v = &rfc()["rfc7914_13"];
        let pem = armoured(&v["key"]);
        let password = v["password"].as_str().unwrap();
        assert!(is_encrypted(&pem));
        assert_eq!(parse_key(&pem).unwrap_err().0, NEEDS_PASSWORD);
        let key = parse_key_with(&pem, Some(password)).unwrap();
        assert!(key.is_private());
        assert_eq!(key.type_name(), "EC P-256");
        let signature = key.sign("ES256", b"data").unwrap();
        let public = parse_key(&key.public_pem()).unwrap();
        assert!(public.verify("ES256", b"data", &signature).unwrap());
        // What is kept is the plain block, which needs no password.
        let plain = decrypted(&pem, Some(password)).unwrap();
        assert!(plain.starts_with("-----BEGIN PRIVATE KEY-----\n") && !is_encrypted(&plain));
        assert_eq!(parse_key(&plain).unwrap(), key);
        let wrong = parse_key_with(&pem, Some("rabbit")).unwrap_err();
        assert!(wrong.0.contains("does not open the key"), "{wrong}");
    }

    /// The forms no RFC has an example of, made with the OpenSSL command
    /// line from the key whose scalar is 1 (`SEC1_256`).
    #[test]
    fn keys_encrypted_by_openssl_open_to_the_key_they_were_made_from() {
        let all: Value = serde_json::from_str(include_str!("jose_openssl_fixtures.json")).unwrap();
        let password = all["password"].as_str().unwrap();
        let plain = parse_key(&pem("EC PRIVATE KEY", SEC1_256)).unwrap();
        for name in [
            "legacy-aes256",
            "legacy-des3",
            "pbes2-pbkdf2",
            "pbes2-des3-sha1",
        ] {
            let text = armoured(&all["keys"][name]);
            assert!(is_encrypted(&text), "{name}");
            assert_eq!(parse_key(&text).unwrap_err().0, NEEDS_PASSWORD, "{name}");
            assert_eq!(
                parse_key_with(&text, Some("")).unwrap_err().0,
                NEEDS_PASSWORD
            );
            assert_eq!(
                parse_key_with(&text, Some(password)).unwrap(),
                plain,
                "{name}"
            );
            let wrong = parse_key_with(&text, Some("Test")).unwrap_err();
            assert!(wrong.0.contains("does not open the key"), "{name}: {wrong}");
            assert!(!wrong.0.contains("Test"), "{wrong}");
        }
        // PBES1 is said to be unsupported, not taken for a wrong password.
        let old = parse_key_with(&armoured(&all["keys"]["pbes1"]), Some(password)).unwrap_err();
        assert!(old.0.contains("not supported"), "{old}");
        // A plain key is as it was, with or without a password.
        let text = pem("EC PRIVATE KEY", SEC1_256);
        assert!(!is_encrypted(&text));
        assert_eq!(decrypted(&text, Some("x")).unwrap(), text);
    }

    /// A file says how much work its password takes: one that asks for
    /// minutes or gigabytes is refused before any of it is done.
    #[test]
    fn an_encrypted_key_that_asks_for_too_much_work_is_refused() {
        // PBES2 with PBKDF2 and 2^31 - 1 rounds, and with scrypt N = 2^30.
        let salt = der(0x04, b"saltsalt");
        let aes = der(
            0x30,
            &[
                der(
                    0x06,
                    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a],
                ),
                der(0x04, &[0; 16]),
            ]
            .concat(),
        );
        let pbes2 = |kdf_oid: &[u8], kdf_params: Vec<u8>| {
            let kdf = der(0x30, &[der(0x06, kdf_oid), der(0x30, &kdf_params)].concat());
            let scheme = der(
                0x30,
                &[
                    der(
                        0x06,
                        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d],
                    ),
                    der(0x30, &[kdf, aes.clone()].concat()),
                ]
                .concat(),
            );
            let file = der(0x30, &[scheme, der(0x04, &[0; 32])].concat());
            pem("ENCRYPTED PRIVATE KEY", &crate::util::b64_encode(&file))
        };
        let hmac_sha256 = der(
            0x30,
            &[
                der(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09]),
                vec![0x05, 0x00],
            ]
            .concat(),
        );
        let pbkdf2 = pbes2(
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c],
            [
                salt.clone(),
                der_uint(&[0x7f, 0xff, 0xff, 0xff]),
                hmac_sha256,
            ]
            .concat(),
        );
        let scrypt = pbes2(
            &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x04, 0x0b],
            [
                salt,
                der_uint(&[0x40, 0, 0, 0]),
                der_uint(&[8]),
                der_uint(&[1]),
            ]
            .concat(),
        );
        let started = std::time::Instant::now();
        for (text, said) in [(pbkdf2, "PBKDF2 rounds"), (scrypt, "1 GiB")] {
            let refused = parse_key_with(&text, Some("x")).unwrap_err();
            assert!(refused.0.contains(said), "{refused}");
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn unusable_key_text_is_refused_without_quoting_it() {
        for text in ["", "hunter2", "{\"kty\":\"oct\"}", "{nope"] {
            let err = parse_key(text).unwrap_err();
            assert!(!err.0.contains("hunter2"), "{err}");
        }
        assert_eq!(
            format!("{:?}", parse_key(&jwk_256()).unwrap()),
            "Key(EC P-256 private)"
        );
    }
}
