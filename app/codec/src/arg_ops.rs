//! The operations that take arguments: keyed hashes, encryption and text
//! operations. Decoder and the conversion tags read the same table. Each is a
//! pure function of its arguments and the text. None reads a file, the clock
//! or the network, so a result depends only on what is written.

use std::io::Read;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt};
use aes_gcm::aes::{Aes128, Aes192, Aes256};
use base64::Engine;
use webprobe_support::jwt;

use crate::decoder_ops::DecodeError;

/// The most bytes one operation may produce, and all the conversion tags of a
/// request together.
pub const MAX_OUTPUT: usize = 16 * 1024 * 1024;

/// A [`DecodeError`] worded like `format!`.
macro_rules! refused {
    ($($words:tt)*) => {
        DecodeError(format!($($words)*))
    };
}

/// What an operation does: its arguments and the text, to the converted text.
type Run = fn(&[&[u8]], &[u8]) -> Result<Vec<u8>, DecodeError>;

/// An operation with arguments.
pub struct BuiltIn {
    pub name: &'static str,
    /// Its name in the Decoder's menu.
    pub label: &'static str,
    /// What each argument is, for a form that asks for them.
    pub params: &'static [&'static str],
    /// The fewest and the most arguments.
    pub min: usize,
    pub max: usize,
    /// How its arguments are written in a tag, for the menu and the documentation.
    pub example: &'static str,
    pub about: &'static str,
    pub run: Run,
}

/// What stands before the name of a stored key in an argument that is a key:
/// `key:signing` is the key called "signing" in the user's key store. Only
/// Decoder looks names up; in a conversion tag the argument is the text as
/// written.
pub const KEY_PREFIX: &str = "key:";

/// The name of the stored key that `arg` stands for, when it is written as
/// one. `text:key:abc` is the literal text "key:abc".
pub fn key_name(arg: &str) -> Option<&str> {
    arg.strip_prefix(KEY_PREFIX).map(str::trim)
}

impl BuiltIn {
    /// The position of the argument that is a key, when there is one.
    pub fn key_param(&self) -> Option<usize> {
        self.params
            .iter()
            .position(|p| matches!(*p, "Key" | "Secret"))
    }
}

pub const BUILT_IN: &[BuiltIn] = &[
    BuiltIn {
        name: "hmac-md5",
        label: "HMAC-MD5",
        params: &["Key", "Result: hex or raw"],
        min: 1,
        max: 2,
        example: "'key'",
        about: "HMAC-MD5 of the text under the key, as hex",
        run: |a, t| hmac("md5", a, t),
    },
    BuiltIn {
        name: "hmac-sha1",
        label: "HMAC-SHA-1",
        params: &["Key", "Result: hex or raw"],
        min: 1,
        max: 2,
        example: "'key'",
        about: "HMAC-SHA-1 of the text under the key, as hex",
        run: |a, t| hmac("sha1", a, t),
    },
    BuiltIn {
        name: "hmac-sha256",
        label: "HMAC-SHA-256",
        params: &["Key", "Result: hex or raw"],
        min: 1,
        max: 2,
        example: "'key'",
        about: "HMAC-SHA-256 of the text under the key, as hex",
        run: |a, t| hmac("sha256", a, t),
    },
    BuiltIn {
        name: "hmac-sha384",
        label: "HMAC-SHA-384",
        params: &["Key", "Result: hex or raw"],
        min: 1,
        max: 2,
        example: "'key'",
        about: "HMAC-SHA-384 of the text under the key, as hex",
        run: |a, t| hmac("sha384", a, t),
    },
    BuiltIn {
        name: "hmac-sha512",
        label: "HMAC-SHA-512",
        params: &["Key", "Result: hex or raw"],
        min: 1,
        max: 2,
        example: "'key'",
        about: "HMAC-SHA-512 of the text under the key, as hex",
        run: |a, t| hmac("sha512", a, t),
    },
    BuiltIn {
        name: "aes-encrypt",
        label: "AES encrypt",
        params: &[
            "Key",
            "Mode",
            "Initialization vector",
            "Additional data (GCM)",
        ],
        min: 1,
        max: 4,
        example: "'key','AES/CBC/PKCS5Padding','iv'",
        about: "AES encryption of the text; gives bytes",
        run: |a, t| aes(a, t, true),
    },
    BuiltIn {
        name: "aes-decrypt",
        label: "AES decrypt",
        params: &[
            "Key",
            "Mode",
            "Initialization vector",
            "Additional data (GCM)",
        ],
        min: 1,
        max: 4,
        example: "'key','AES/CBC/PKCS5Padding','iv'",
        about: "AES decryption of the bytes",
        run: |a, t| aes(a, t, false),
    },
    BuiltIn {
        name: "xor",
        label: "XOR",
        params: &["Key"],
        min: 1,
        max: 1,
        example: "'key'",
        about: "each byte XORed with the key, repeated; gives bytes",
        run: xor,
    },
    BuiltIn {
        name: "jwt",
        label: "Sign as JWT",
        params: &["Algorithm", "Secret"],
        min: 1,
        max: 2,
        example: "'HS256','secret'",
        about: "the text as the claims of a signed JSON Web Token",
        run: jwt_of,
    },
    BuiltIn {
        name: "repeat",
        label: "Repeat",
        params: &["Times"],
        min: 1,
        max: 1,
        example: "3",
        about: "the text that many times",
        run: repeat,
    },
    BuiltIn {
        name: "replace",
        label: "Replace",
        params: &["Find", "Replace with"],
        min: 2,
        max: 2,
        example: "'find','with'",
        about: "every occurrence of the first argument replaced by the second",
        run: replace,
    },
    BuiltIn {
        name: "substring",
        label: "Substring",
        params: &["From byte", "To byte"],
        min: 1,
        max: 2,
        example: "0,8",
        about: "the bytes from the first position up to the second",
        run: substring,
    },
    BuiltIn {
        name: "uppercase",
        label: "Upper case",
        params: &[],
        min: 0,
        max: 0,
        example: "",
        about: "the text in upper case",
        run: |_, t| Ok(String::from_utf8_lossy(t).to_uppercase().into_bytes()),
    },
    BuiltIn {
        name: "lowercase",
        label: "Lower case",
        params: &[],
        min: 0,
        max: 0,
        example: "",
        about: "the text in lower case",
        run: |_, t| Ok(String::from_utf8_lossy(t).to_lowercase().into_bytes()),
    },
    BuiltIn {
        name: "length",
        label: "Length",
        params: &[],
        min: 0,
        max: 0,
        example: "",
        about: "the number of bytes of the text",
        run: |_, t| Ok(t.len().to_string().into_bytes()),
    },
    BuiltIn {
        name: "reverse",
        label: "Reverse",
        params: &[],
        min: 0,
        max: 0,
        example: "",
        about: "the characters in reverse order",
        run: |_, t| Ok(text_of(t)?.chars().rev().collect::<String>().into_bytes()),
    },
    BuiltIn {
        name: "base64url-encode",
        label: "Base64url encode",
        params: &[],
        min: 0,
        max: 0,
        example: "",
        about: "Base64 with - and _, without padding, as in a JSON Web Token",
        run: |_, t| {
            Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(t)
                .into_bytes())
        },
    },
    BuiltIn {
        name: "base64url-decode",
        label: "Base64url decode",
        params: &[],
        min: 0,
        max: 0,
        example: "",
        about: "the bytes of Base64 in either alphabet, padded or not",
        run: |_, t| base64_any(t).ok_or_else(|| "the text is not Base64".into()),
    },
    BuiltIn {
        name: "base32-encode",
        label: "Base32 encode",
        params: &[],
        min: 0,
        max: 0,
        example: "",
        about: "Base32 with padding (RFC 4648)",
        run: |_, t| Ok(base32_encode(t)),
    },
    BuiltIn {
        name: "base32-decode",
        label: "Base32 decode",
        params: &[],
        min: 0,
        max: 0,
        example: "",
        about: "the bytes of Base32, in any letter case, padded or not",
        run: |_, t| base32_decode(t).ok_or_else(|| "the text is not Base32".into()),
    },
    BuiltIn {
        name: "url-encode-component",
        label: "URL encode special characters",
        params: &[],
        min: 0,
        max: 0,
        example: "",
        about: "URL encoding of all but letters, digits and - . _ ~",
        run: |_, t| Ok(url_encode_component(t)),
    },
    BuiltIn {
        name: "json-escape",
        label: "JSON escape",
        params: &[],
        min: 0,
        max: 0,
        example: "",
        about: "the text as it stands between the quotes of a JSON string",
        run: json_escape,
    },
    BuiltIn {
        name: "json-unescape",
        label: "JSON unescape",
        params: &[],
        min: 0,
        max: 0,
        example: "",
        about: "the text of a JSON string's contents, \\uXXXX included",
        run: json_unescape,
    },
    BuiltIn {
        name: "unicode-escape",
        label: "Unicode escape",
        params: &[],
        min: 0,
        max: 0,
        example: "",
        about: "every character as \\uXXXX, as JSON and JavaScript read it",
        run: |_, t| {
            let units = text_of(t)?.encode_utf16();
            Ok(units
                .flat_map(|u| format!("\\u{u:04x}").into_bytes())
                .collect())
        },
    },
    BuiltIn {
        name: "deflate",
        label: "Deflate",
        params: &["Format: raw or zlib"],
        min: 0,
        max: 1,
        example: "raw",
        about: "the text compressed, as in a SAML redirect; gives bytes",
        run: deflate,
    },
    BuiltIn {
        name: "inflate",
        label: "Inflate",
        params: &["Format: raw or zlib"],
        min: 0,
        max: 1,
        example: "raw",
        about: "deflated bytes uncompressed",
        run: inflate,
    },
];

/// The operation of this name, in any letter case.
pub fn find(name: &str) -> Option<usize> {
    BUILT_IN
        .iter()
        .position(|b| b.name.eq_ignore_ascii_case(name))
}

fn hex_decode(text: &[u8]) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

pub(crate) fn hex_encode(bytes: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 15)]])
        .collect()
}

fn text_of(bytes: &[u8]) -> Result<&str, DecodeError> {
    std::str::from_utf8(bytes).map_err(|_| "the bytes are not text (UTF-8)".into())
}

/// Base64 of either alphabet, padded or not, with spaces anywhere.
fn base64_any(text: &[u8]) -> Option<Vec<u8>> {
    let text: Vec<u8> = text
        .iter()
        .filter(|b| **b != b'=' && !b.is_ascii_whitespace())
        .map(|b| match b {
            b'-' => b'+',
            b'_' => b'/',
            other => *other,
        })
        .collect();
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(text)
        .ok()
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().div_ceil(5) * 8);
    for group in bytes.chunks(5) {
        let mut block = [0u8; 8];
        block[3..3 + group.len()].copy_from_slice(group);
        let bits = u64::from_be_bytes(block);
        let digits = (group.len() * 8).div_ceil(5);
        for i in 0..8 {
            out.push(if i < digits {
                BASE32[(bits >> (35 - 5 * i)) as usize & 31]
            } else {
                b'='
            });
        }
    }
    out
}

fn base32_decode(text: &[u8]) -> Option<Vec<u8>> {
    let kept: Vec<u8> = text
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let end = kept.iter().rposition(|b| *b != b'=').map_or(0, |i| i + 1);
    let mut out = Vec::with_capacity(end * 5 / 8);
    for group in kept[..end].chunks(8) {
        // 1, 3 and 6 digits end inside a byte: no encoder gives them.
        if matches!(group.len(), 1 | 3 | 6) {
            return None;
        }
        let mut bits = 0u64;
        for digit in group {
            let digit = digit.to_ascii_uppercase();
            let value = BASE32.iter().position(|b| *b == digit)?;
            bits = bits << 5 | value as u64;
        }
        bits <<= 5 * (8 - group.len());
        out.extend_from_slice(&bits.to_be_bytes()[3..3 + group.len() * 5 / 8]);
    }
    Some(out)
}

fn url_encode_component(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for b in text {
        if b.is_ascii_alphanumeric() || b"-._~".contains(b) {
            out.push(*b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
    out
}

fn json_escape(_: &[&[u8]], text: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let quoted = serde_json::Value::from(text_of(text)?).to_string();
    Ok(quoted.as_bytes()[1..quoted.len() - 1].to_vec())
}

fn json_unescape(_: &[&[u8]], text: &[u8]) -> Result<Vec<u8>, DecodeError> {
    serde_json::from_str::<String>(&format!("\"{}\"", text_of(text)?))
        .map(String::into_bytes)
        .map_err(|_| "the text is not what stands between the quotes of a JSON string".into())
}

/// Whether the format argument of `deflate` and `inflate` is zlib's.
fn is_zlib(args: &[&[u8]]) -> Result<bool, DecodeError> {
    match args.first().map(|a| word(a)).as_deref() {
        None | Some("" | "raw") => Ok(false),
        Some("zlib") => Ok(true),
        Some(other) => Err(refused!("the format is raw or zlib, not {other:?}")),
    }
}

fn deflate(args: &[&[u8]], text: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let level = flate2::Compression::default();
    let mut out = Vec::new();
    if is_zlib(args)? {
        flate2::read::ZlibEncoder::new(text, level).read_to_end(&mut out)
    } else {
        flate2::read::DeflateEncoder::new(text, level).read_to_end(&mut out)
    }
    .map_err(|e| refused!("the text could not be compressed: {e}"))?;
    Ok(out)
}

fn inflate(args: &[&[u8]], text: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let mut out = Vec::new();
    let limit = MAX_OUTPUT as u64 + 1;
    if is_zlib(args)? {
        flate2::read::ZlibDecoder::new(text)
            .take(limit)
            .read_to_end(&mut out)
    } else {
        flate2::read::DeflateDecoder::new(text)
            .take(limit)
            .read_to_end(&mut out)
    }
    .map_err(|_| DecodeError::from("the bytes are not deflated data of this format"))?;
    if out.len() > MAX_OUTPUT {
        return Err(refused!(
            "the result would be over the {} MiB limit",
            MAX_OUTPUT >> 20
        ));
    }
    Ok(out)
}

/// The bytes of a key, an initialization vector or the like. As written,
/// they are the text's own bytes; `hex:` and `base64:` (either alphabet,
/// padding or not) in front give bytes that cannot be typed, and `text:`
/// takes the rest as it is.
fn bytes_of(arg: &[u8], what: &str) -> Result<Vec<u8>, DecodeError> {
    if let Some(hex) = arg.strip_prefix(b"hex:") {
        return hex_decode(hex).ok_or_else(|| refused!("the {what} is not hex"));
    }
    if let Some(b64) = arg.strip_prefix(b"base64:") {
        return base64_any(b64).ok_or_else(|| refused!("the {what} is not base64"));
    }
    Ok(arg.strip_prefix(b"text:").unwrap_or(arg).to_vec())
}

fn word(arg: &[u8]) -> String {
    String::from_utf8_lossy(arg).trim().to_ascii_lowercase()
}

fn hmac(hash: &str, args: &[&[u8]], text: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let key = bytes_of(args[0], "key")?;
    let mac = jwt::hmac_named(hash, &key, text).unwrap_or_default();
    match args.get(1).map(|a| word(a)).as_deref() {
        None | Some("hex") => Ok(hex_encode(&mac)),
        Some("raw") => Ok(mac),
        Some(other) => Err(refused!("the second argument is hex or raw, not {other:?}")),
    }
}

fn xor(args: &[&[u8]], text: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let key = bytes_of(args[0], "key")?;
    if key.is_empty() {
        return Err("the key is empty".into());
    }
    Ok(text
        .iter()
        .zip(key.iter().cycle())
        .map(|(b, k)| b ^ k)
        .collect())
}

fn jwt_of(args: &[&[u8]], text: &[u8]) -> Result<Vec<u8>, DecodeError> {
    const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let alg = String::from_utf8_lossy(args[0]).trim().to_string();
    let header = serde_json::json!({"alg": alg, "typ": "JWT"}).to_string();
    let input = format!("{}.{}", B64.encode(header), B64.encode(text));
    if alg.eq_ignore_ascii_case("none") {
        return Ok(format!("{input}.").into_bytes());
    }
    let secret = bytes_of(args.get(1).copied().unwrap_or_default(), "secret")?;
    let mac = jwt::hmac_for(&alg, &secret, input.as_bytes())
        .ok_or_else(|| refused!("the algorithm is HS256, HS384, HS512 or none, not {alg:?}"))?;
    Ok(format!("{input}.{}", B64.encode(mac)).into_bytes())
}

fn number(arg: &[u8], what: &str) -> Result<usize, DecodeError> {
    String::from_utf8_lossy(arg)
        .trim()
        .parse()
        .map_err(|_| refused!("the {what} is not a whole number"))
}

fn repeat(args: &[&[u8]], text: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let count = number(args[0], "count")?;
    // DecodeError before it is made: the limit on converted text would only
    // see it afterwards.
    if text.len().saturating_mul(count) > MAX_OUTPUT {
        return Err(refused!(
            "the result would be over the {} MiB limit",
            MAX_OUTPUT >> 20
        ));
    }
    Ok(text.repeat(count))
}

fn replace(args: &[&[u8]], text: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let (find, with) = (args[0], args[1]);
    if find.is_empty() {
        return Err("the text to find is empty".into());
    }
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if text[i..].starts_with(find) {
            if out.len() + with.len() > MAX_OUTPUT {
                return Err(refused!(
                    "the result would be over the {} MiB limit",
                    MAX_OUTPUT >> 20
                ));
            }
            out.extend_from_slice(with);
            i += find.len();
        } else {
            out.push(text[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn substring(args: &[&[u8]], text: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let from = number(args[0], "start")?.min(text.len());
    let to = match args.get(1) {
        Some(end) => number(end, "end")?.min(text.len()),
        None => text.len(),
    };
    Ok(text.get(from..to.max(from)).unwrap_or_default().to_vec())
}

// ----- AES -----

enum Aes {
    K128(Aes128),
    K192(Aes192),
    K256(Aes256),
}

impl Aes {
    fn new(key: &[u8]) -> Result<Aes, DecodeError> {
        let made = match key.len() {
            16 => Aes128::new_from_slice(key).ok().map(Aes::K128),
            24 => Aes192::new_from_slice(key).ok().map(Aes::K192),
            32 => Aes256::new_from_slice(key).ok().map(Aes::K256),
            _ => None,
        };
        made.ok_or_else(|| refused!("an AES key is 16, 24 or 32 bytes, not {}", key.len()))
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Cbc,
    Ecb,
    Gcm,
}

/// Mode and whether the text is padded, from a Java-style transformation
/// ("AES/CBC/PKCS5Padding") or the mode alone ("CBC").
fn transformation(text: &str) -> Result<(Mode, bool), DecodeError> {
    let lower = text.trim().to_ascii_lowercase();
    let mut parts = lower.split('/');
    let first = parts.next().unwrap_or_default();
    let (mode, padding) = if first == "aes" {
        (parts.next().unwrap_or("cbc"), parts.next())
    } else {
        (first, parts.next())
    };
    let mode = match mode {
        "cbc" => Mode::Cbc,
        "ecb" => Mode::Ecb,
        "gcm" => Mode::Gcm,
        other => return Err(refused!("the mode is CBC, ECB or GCM, not {other:?}")),
    };
    let padded = match padding {
        None => mode != Mode::Gcm,
        Some("pkcs5padding" | "pkcs7padding") if mode != Mode::Gcm => true,
        Some("nopadding") => false,
        Some(other) => {
            return Err(refused!(
                "the padding is PKCS5Padding or NoPadding (GCM: NoPadding), not {other:?}"
            ));
        }
    };
    Ok((mode, padded))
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

fn gcm(key: &[u8], iv: &[u8], aad: &[u8], msg: &[u8], seal: bool) -> Result<Vec<u8>, DecodeError> {
    use aes_gcm::aead::consts::U12;
    if iv.len() != 12 {
        return Err(refused!(
            "AES-GCM takes an initialization vector of 12 bytes, not {}",
            iv.len()
        ));
    }
    let payload = Payload { msg, aad };
    let out = match key.len() {
        16 => gcm_with::<aes_gcm::Aes128Gcm>(key, iv, payload, seal),
        24 => gcm_with::<aes_gcm::AesGcm<Aes192, U12>>(key, iv, payload, seal),
        32 => gcm_with::<aes_gcm::Aes256Gcm>(key, iv, payload, seal),
        n => return Err(refused!("an AES key is 16, 24 or 32 bytes, not {n}")),
    };
    out.ok_or_else(|| {
        if seal {
            DecodeError::from("AES-GCM encryption failed")
        } else {
            DecodeError::from(
                "the authentication tag does not match (the wrong key, vector or data)",
            )
        }
    })
}

/// `aes-encrypt(key[, transformation[, iv[, aad]]])` and `aes-decrypt`.
/// GCM gives the ciphertext followed by its 16-byte tag, and reads that.
fn aes(args: &[&[u8]], text: &[u8], encrypt: bool) -> Result<Vec<u8>, DecodeError> {
    let key = bytes_of(args[0], "key")?;
    // A mode left empty before a vector is the usual one, like no mode.
    let (mode, padded) = match args.get(1) {
        Some(t) if !t.trim_ascii().is_empty() => transformation(&String::from_utf8_lossy(t))?,
        _ => (Mode::Cbc, true),
    };
    let iv = bytes_of(
        args.get(2).copied().unwrap_or_default(),
        "initialization vector",
    )?;
    let aad = bytes_of(args.get(3).copied().unwrap_or_default(), "additional data")?;
    if mode != Mode::Gcm && args.len() > 3 {
        return Err("additional data (a fourth argument) is for GCM only".into());
    }
    if mode == Mode::Gcm {
        return gcm(&key, &iv, &aad, text, encrypt);
    }
    let cipher = Aes::new(&key)?;
    let mut previous = [0u8; 16];
    match mode {
        Mode::Cbc => {
            previous = iv.as_slice().try_into().map_err(|_| {
                refused!(
                    "AES-CBC takes an initialization vector of 16 bytes, not {}",
                    iv.len()
                )
            })?;
        }
        _ if !iv.is_empty() => return Err("AES-ECB takes no initialization vector".into()),
        _ => {}
    }
    let mut data = text.to_vec();
    if encrypt && padded {
        let pad = 16 - data.len() % 16;
        data.resize(data.len() + pad, pad as u8);
    }
    if !data.len().is_multiple_of(16) || (!encrypt && data.is_empty() && padded) {
        return Err(refused!(
            "the text is {} bytes, not whole blocks of 16{}",
            data.len(),
            if encrypt { " (NoPadding)" } else { "" }
        ));
    }
    for chunk in data.as_chunks_mut::<16>().0 {
        if encrypt {
            if mode == Mode::Cbc {
                for (b, p) in chunk.iter_mut().zip(previous) {
                    *b ^= p;
                }
            }
            cipher.encrypt(chunk);
            previous = *chunk;
        } else {
            let taken = *chunk;
            cipher.decrypt(chunk);
            if mode == Mode::Cbc {
                for (b, p) in chunk.iter_mut().zip(previous) {
                    *b ^= p;
                }
            }
            previous = taken;
        }
    }
    if !encrypt && padded {
        let pad = usize::from(data.last().copied().unwrap_or(0));
        if pad == 0
            || pad > 16
            || data[data.len() - pad..]
                .iter()
                .any(|b| usize::from(*b) != pad)
        {
            return Err("the padding is wrong (the wrong key or vector, or NoPadding)".into());
        }
        data.truncate(data.len() - pad);
    }
    Ok(data)
}
