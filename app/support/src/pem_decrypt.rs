//! Private keys in an encrypted PEM block, opened with their password.
//!
//! Two forms are read. PKCS#8 `ENCRYPTED PRIVATE KEY` (RFC 5958) with PBES2
//! (RFC 8018): PBKDF2 or scrypt (RFC 7914), then AES-CBC or triple DES; the
//! `pkcs5` crate does the work. And the older form OpenSSL wrote for
//! `RSA PRIVATE KEY` and `EC PRIVATE KEY` blocks, with `Proc-Type:
//! 4,ENCRYPTED` and `DEK-Info` header lines (RFC 1421): the key is MD5 over
//! the password and the first eight bytes of the IV, repeated until it is
//! long enough.
//!
//! A file says how much work its password takes. The limits below keep a
//! file from someone else from holding the program for minutes or taking
//! gigabytes. Errors never quote the file or the password.

use aes_gcm::aes::cipher::{Array, BlockCipherDecrypt, BlockSizeUser, KeyInit};
use aes_gcm::aes::{Aes128, Aes192, Aes256};
use pkcs5::der::Decode;
use pkcs5::pbes2::Kdf;

use crate::jwt::{SignError, tlv};

/// A PEM block: its label, the header lines some old files have between
/// the label and the Base64 (RFC 1421), and what the Base64 holds.
pub(crate) struct Pem<'a> {
    pub label: &'a str,
    pub headers: Vec<(&'a str, &'a str)>,
    pub der: Vec<u8>,
}

/// The first PEM block that is not curve parameters.
pub(crate) fn pem_block(text: &str) -> Option<Pem<'_>> {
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

/// The most PBKDF2 rounds a file may ask for: about ten seconds of work.
pub const MAX_PBKDF2_ROUNDS: u32 = 10_000_000;
/// The most memory scrypt may take: 1 GiB, which is what the example of
/// RFC 7914, section 13, takes (N = 2^20, r = 8).
pub const MAX_SCRYPT_MEMORY: u64 = 1 << 30;
/// The most scrypt passes over that memory.
pub const MAX_SCRYPT_PARALLEL: u16 = 16;

fn error(text: &str) -> SignError {
    SignError(text.to_string())
}

/// What a password that does not open the key is told. A wrong password
/// and a damaged file cannot be told apart.
pub(crate) fn wrong_password() -> SignError {
    error("the password does not open the key (or the file is damaged)")
}

/// Whether the block needs a password.
pub(crate) fn is_encrypted(pem: &Pem<'_>) -> bool {
    pem.label == "ENCRYPTED PRIVATE KEY" || dek_info(pem).is_some() || proc_type_encrypted(pem)
}

fn proc_type_encrypted(pem: &Pem<'_>) -> bool {
    pem.headers
        .iter()
        .any(|(name, value)| name.eq_ignore_ascii_case("Proc-Type") && value.contains("ENCRYPTED"))
}

fn dek_info<'a>(pem: &Pem<'a>) -> Option<&'a str> {
    pem.headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("DEK-Info"))
        .map(|(_, value)| *value)
}

/// The label and the bytes of the plain block the password opens.
pub(crate) fn open(pem: &Pem<'_>, password: &str) -> Result<(String, Vec<u8>), SignError> {
    if pem.label == "ENCRYPTED PRIVATE KEY" {
        return pkcs8(&pem.der, password).map(|der| ("PRIVATE KEY".to_string(), der));
    }
    let info = dek_info(pem).ok_or_else(|| error("the encrypted key has no DEK-Info line"))?;
    legacy(info, &pem.der, password).map(|der| (pem.label.to_string(), der))
}

/// RFC 5958 `EncryptedPrivateKeyInfo`: the algorithm, then the data.
fn pkcs8(der: &[u8], password: &str) -> Result<Vec<u8>, SignError> {
    let bad = || error("the encrypted private key could not be read");
    let (body, _) = tlv(der, 0x30).ok_or_else(bad)?;
    let (_, after) = tlv(body, 0x30).ok_or_else(bad)?;
    let algorithm = &body[..body.len() - after.len()];
    let (data, _) = tlv(after, 0x04).ok_or_else(bad)?;
    let scheme = pkcs5::EncryptionScheme::from_der(algorithm).map_err(|_| {
        error(
            "the key is encrypted in a way that is not supported (PBES2 with AES or triple DES is)",
        )
    })?;
    let params = scheme.pbes2().ok_or_else(|| {
        error("the key is encrypted with PBES1, which is not supported: convert it with PBES2")
    })?;
    match &params.kdf {
        Kdf::Pbkdf2(p) if p.iteration_count > MAX_PBKDF2_ROUNDS => {
            return Err(SignError(format!(
                "the key asks for {} PBKDF2 rounds; at most {MAX_PBKDF2_ROUNDS} are done",
                p.iteration_count
            )));
        }
        Kdf::Scrypt(p) => {
            let memory = p
                .cost_parameter
                .saturating_mul(u64::from(p.block_size))
                .saturating_mul(128);
            if memory > MAX_SCRYPT_MEMORY || p.parallelization > MAX_SCRYPT_PARALLEL {
                return Err(error(
                    "the key asks scrypt for more than 1 GiB of memory or 16 passes; that is not done",
                ));
            }
        }
        Kdf::Pbkdf2(_) => {}
        _ => return Err(error("the key's password function is not supported")),
    }
    scheme.decrypt(password, data).map_err(|_| wrong_password())
}

/// OpenSSL's `EVP_BytesToKey` with MD5 and one round.
fn bytes_to_key(password: &[u8], salt: &[u8], len: usize) -> Vec<u8> {
    use md5::Digest;
    let mut key = Vec::with_capacity(len + 16);
    let mut last: Vec<u8> = Vec::new();
    while key.len() < len {
        let mut md5 = md5::Md5::new();
        md5.update(&last);
        md5.update(password);
        md5.update(salt);
        last = md5.finalize().to_vec();
        key.extend_from_slice(&last);
    }
    key.truncate(len);
    key
}

/// CBC decryption with the padding of RFC 1423 taken off.
fn cbc<C: BlockCipherDecrypt + BlockSizeUser + KeyInit>(
    key: &[u8],
    iv: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, SignError> {
    let size = C::block_size();
    let cipher = C::new_from_slice(key).map_err(|_| wrong_password())?;
    if iv.len() != size || data.is_empty() || !data.len().is_multiple_of(size) {
        return Err(error("the encrypted key is not whole cipher blocks"));
    }
    let mut out = Vec::with_capacity(data.len());
    let mut previous = iv;
    for chunk in data.chunks(size) {
        let mut block = Array::<u8, C::BlockSize>::try_from(chunk)
            .map_err(|_| error("the encrypted key is not whole cipher blocks"))?;
        cipher.decrypt_block(&mut block);
        out.extend(block.iter().zip(previous).map(|(b, p)| b ^ p));
        previous = chunk;
    }
    let pad = usize::from(out.last().copied().unwrap_or(0));
    if pad == 0
        || pad > size
        || out[out.len() - pad..]
            .iter()
            .any(|b| usize::from(*b) != pad)
    {
        return Err(wrong_password());
    }
    out.truncate(out.len() - pad);
    Ok(out)
}

/// The `DEK-Info: CIPHER,IV` form.
fn legacy(info: &str, data: &[u8], password: &str) -> Result<Vec<u8>, SignError> {
    let (cipher, iv) = info
        .split_once(',')
        .ok_or_else(|| error("the DEK-Info line of the encrypted key could not be read"))?;
    let iv = crate::util::hex_decode(iv.trim())
        .ok()
        .filter(|iv| iv.len() >= 8)
        .ok_or_else(|| error("the DEK-Info line of the encrypted key could not be read"))?;
    let key = |len| bytes_to_key(password.as_bytes(), &iv[..8], len);
    match cipher.trim().to_ascii_uppercase().as_str() {
        "AES-128-CBC" => cbc::<Aes128>(&key(16), &iv, data),
        "AES-192-CBC" => cbc::<Aes192>(&key(24), &iv, data),
        "AES-256-CBC" => cbc::<Aes256>(&key(32), &iv, data),
        "DES-EDE3-CBC" => cbc::<des::TdesEde3>(&key(24), &iv, data),
        _ => Err(error(
            "the key is encrypted with a cipher that is not supported (AES-CBC and DES-EDE3-CBC are)",
        )),
    }
}
