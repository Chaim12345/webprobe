//! Keys for signing and verifying JSON Web Tokens by hand: RSA and EC keys
//! read from PEM or JWK, their public parts, and the signature operations
//! over them (ring). HMAC needs no key object: see [`crate::jwt::hmac_for`].
//!
//! Limits: ring signs with RSA keys of 2048 to 4096 bits and with the P-256
//! and P-384 curves. P-521 (ES512) and EdDSA are not supported.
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

/// The curve of an EC key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
}

impl Curve {
    pub(crate) fn size(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Curve::P256 => "P-256",
            Curve::P384 => "P-384",
        }
    }

    fn oid(self) -> &'static [u8] {
        match self {
            Curve::P256 => OID_P256,
            Curve::P384 => OID_P384,
        }
    }

    fn of_oid(oid: &[u8]) -> Option<Curve> {
        match oid {
            OID_P256 => Some(Curve::P256),
            OID_P384 => Some(Curve::P384),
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
}

/// An RSA or EC key, private or public.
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
fn tlv(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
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
    let curve = named.ok_or("only the P-256 and P-384 curves are supported")?;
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
            let curve = curve
                .and_then(Curve::of_oid)
                .ok_or("only the P-256 and P-384 curves are supported")?;
            sec1(inner, Some(curve))
        }
        _ => Err("only RSA and EC keys are supported".into()),
    }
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
            curve: curve
                .and_then(Curve::of_oid)
                .ok_or("only the P-256 and P-384 curves are supported")?,
            point: key.to_vec(),
            private: None,
        })),
        _ => Err("only RSA and EC keys are supported".into()),
    }
}

/// The first PEM block that is not curve parameters: (label, DER).
fn pem_block(text: &str) -> Option<(&str, Vec<u8>)> {
    let mut lines = text.lines().map(str::trim);
    while let Some(line) = lines.next() {
        let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        else {
            continue;
        };
        let body: String = lines
            .by_ref()
            .take_while(|l| !l.starts_with("-----END "))
            .collect();
        if label != "EC PARAMETERS" {
            return Some((label, crate::util::b64_decode(&body).ok()?));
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
            .ok_or_else(|| "the JWK set holds no RSA or EC key".into());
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
                _ => return Err("only the P-256 and P-384 curves are supported".into()),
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
        _ => Err("only RSA and EC keys are supported".into()),
    }
}

/// An RSA or EC key from PEM (PKCS#8, PKCS#1, SEC1, SubjectPublicKeyInfo)
/// or JWK text. Encrypted PEM is not supported.
pub fn parse_key(text: &str) -> Result<Key, SignError> {
    let text = text.trim();
    if text.starts_with('{') {
        let value: Value = serde_json::from_str(text).map_err(|_| unreadable("JWK"))?;
        return jwk(&value);
    }
    let (label, der) = pem_block(text).ok_or("not a PEM block or a JWK")?;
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
        _ => Err("unsupported PEM block (encrypted keys are not supported)".into()),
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
pub const GENERATED: &[&str] = &["RSA 2048", "EC P-256", "EC P-384"];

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
        other => Err(SignError(format!(
            "no key of type {other:?} can be generated"
        ))),
    }
}

impl Key {
    pub fn is_private(&self) -> bool {
        match &self.0 {
            Material::Rsa { private, .. } | Material::Ec { private, .. } => private.is_some(),
        }
    }

    /// "RSA", "EC P-256" or "EC P-384".
    pub fn type_name(&self) -> &'static str {
        match &self.0 {
            Material::Rsa { .. } => "RSA",
            Material::Ec {
                curve: Curve::P256, ..
            } => "EC P-256",
            Material::Ec {
                curve: Curve::P384, ..
            } => "EC P-384",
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
                curve,
                point,
                private,
            } => {
                let signing = match curve {
                    Curve::P256 => &sig::ECDSA_P256_SHA256_FIXED_SIGNING,
                    Curve::P384 => &sig::ECDSA_P384_SHA384_FIXED_SIGNING,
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
            Material::Ec { curve, point, .. } => {
                let params: &'static sig::EcdsaVerificationAlgorithm = match curve {
                    Curve::P256 => &sig::ECDSA_P256_SHA256_FIXED,
                    Curve::P384 => &sig::ECDSA_P384_SHA384_FIXED,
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
        }
    }

    /// The PKCS#1 `RSAPrivateKey` of a private RSA key.
    pub(crate) fn rsa_private_der(&self) -> Option<&[u8]> {
        match &self.0 {
            Material::Rsa { private, .. } => private.as_deref(),
            Material::Ec { .. } => None,
        }
    }

    /// The PKCS#1 `RSAPublicKey` of an RSA key.
    pub(crate) fn rsa_public_pkcs1_der(&self) -> Option<Vec<u8>> {
        match &self.0 {
            Material::Rsa { n, e, .. } => Some(der(0x30, &[der_uint(n), der_uint(e)].concat())),
            Material::Ec { .. } => None,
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
            Material::Rsa { .. } => None,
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
        for (&kind, alg) in GENERATED.iter().zip(["PS256", "ES256", "ES384"]) {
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
        assert!(generate("EC P-521").is_err());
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
