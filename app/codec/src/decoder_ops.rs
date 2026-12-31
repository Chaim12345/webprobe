// Burp Decoder parity (task F-01): `Op` names one decoder operation, `apply` runs
// it, `pipeline` chains several.  Pure and I/O-free, so every function is directly
// testable.  Base64, hex and HTML entities delegate to `util` (the proxy's own
// codecs — one implementation to keep correct); URL, ASCII hex, ROT13, the digests
// and SmartDecode live here because nothing else needed them.

use webprobe_support::hash_list::{self, HashSpec};
use webprobe_support::util;

/// One Decoder operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Percent-encode with RFC 3986 unreserved passthrough; decode reads `+` as a space.
    UrlEncode,
    UrlDecode,
    HtmlEncode,
    HtmlDecode,
    Base64Encode,
    Base64Decode,
    /// Bytes as `\xNN` escapes (Burp's "ASCII hex").
    AsciiHexEncode,
    AsciiHexDecode,
    HexEncode,
    HexDecode,
    /// Decimal number tokens rewritten in octal (Burp's "Octal", a numeric
    /// radix conversion measured on 2026.11.2: "72 105" -> "110 151").
    OctalEncode,
    OctalDecode,
    /// Decimal number tokens rewritten in binary (Burp's "Binary":
    /// "72 105" -> "1001000 1101001").
    BinaryEncode,
    BinaryDecode,
    /// UTF-8 text -> GZIP bytes -> standard padded base64 text.
    /// Decode expects that base64 representation and rejects non-UTF-8 output.
    /// Raw compressed text from older versions is deliberately not accepted.
    GzipEncode,
    GzipDecode,
    Rot13,
    Md5,
    Sha1,
    Sha256,
    Sha512,
    /// One of the 82 entries of Burp's Decoder Hash menu (parity with real
    /// Burp Community 2026.11.2); see `hash_list::MENU`.
    Hash(&'static HashSpec),
    /// Guess which single encoding layer was applied and undo it.
    SmartDecode,
}

/// The most bytes one operation with arguments may produce, and all the
/// conversion tags of a request together.
pub const MAX_OUTPUT: usize = 16 * 1024 * 1024;

/// Run one operation.  `Err` carries a human-readable reason; nothing panics.
pub fn apply(op: Op, input: &str) -> Result<String, String> {
    match op {
        Op::UrlEncode => Ok(url_encode(input)),
        Op::UrlDecode => Ok(url_decode(input)),
        Op::HtmlEncode => Ok(util::html_encode(input)),
        Op::HtmlDecode => Ok(util::html_decode(input)),
        Op::Base64Encode => Ok(util::b64_encode(input.as_bytes())),
        Op::Base64Decode => base64_decode(input),
        Op::AsciiHexEncode => Ok(ascii_hex_encode(input)),
        Op::AsciiHexDecode => ascii_hex_decode(input),
        Op::HexEncode => Ok(hex_encode_number(input)),
        Op::HexDecode => {
            // The reference Decoder's Hex decode reads its input as one
            // hexadecimal integer and shows the decimal value:
            // `68656c6c6f` -> `448378203247`. Whitespace around the digits
            // is ignored; a non-hex byte reports its offset, and a value
            // above u64::MAX is a clear inline error. Decoding pairs as
            // bytes lives in ascii_hex_decode.
            let digits = input.trim();
            if digits.is_empty() {
                return Err("no hex digits found".into());
            }
            // Offsets count the original input, not the trimmed slice.
            let start = input.len() - input.trim_start().len();
            for (at, b) in digits.bytes().enumerate() {
                if !b.is_ascii_hexdigit() {
                    return Err(format!("not a hex digit at byte {}", start + at));
                }
            }
            u64::from_str_radix(digits, 16)
                .map(|value| value.to_string())
                .map_err(|_| "hex value exceeds the 64-bit range".to_string())
        }
        Op::OctalEncode => Ok(octal_encode(input)),
        Op::OctalDecode => octal_decode(input),
        Op::BinaryEncode => Ok(binary_encode(input)),
        Op::BinaryDecode => binary_decode(input),
        Op::GzipEncode => gzip_encode(input),
        Op::GzipDecode => gzip_decode(input),
        Op::Rot13 => Ok(rot13(input)),
        Op::Hash(spec) => hash_list::digest_hex(spec, input.as_bytes()),
        Op::Md5 => Ok(md5_hex(input.as_bytes().to_vec())),
        Op::Sha1 => Ok(sha1_hex(input.as_bytes().to_vec())),
        Op::Sha256 => Ok(sha256_hex(input.as_bytes().to_vec())),
        Op::Sha512 => Ok(sha512_hex(input)),
        Op::SmartDecode => smart_decode(input),
    }
}

/// Run one operation on bytes, as the Decoder's stages hold them (#958):
/// the byte codecs (URL, Base64, ASCII hex, GZIP and the digests) read and
/// write bytes exactly, so a lone non-UTF-8 byte such as 0xa0 passes
/// through; the text operations (HTML, the number radix conversions,
/// ROT13, Smart decode) read the bytes as UTF-8 text, lossily.
pub fn apply_bytes(op: Op, input: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let text = || String::from_utf8_lossy(input).into_owned();
    match op {
        Op::UrlEncode => Ok(url_encode_bytes(input).into_bytes()),
        Op::UrlDecode => Ok(url_decode_bytes(input)),
        Op::Base64Encode => Ok(util::b64_encode(input).into_bytes()),
        Op::Base64Decode => base64_decode_bytes(&text()),
        Op::AsciiHexEncode => Ok(ascii_hex_encode_bytes(input).into_bytes()),
        Op::AsciiHexDecode => ascii_hex_decode_bytes(&text()),
        Op::GzipEncode => Ok(gzip_compress(input).map(|c| util::b64_encode(&c).into_bytes())?),
        Op::GzipDecode => {
            // Smart decode's gzip layer hands the raw gzip bytes here; the
            // menus hand the Base64 text that GZIP encode made.
            let decoded;
            let compressed: &[u8] = if input.starts_with(&GZIP_MARK) {
                input
            } else {
                use base64::Engine;
                decoded = base64::engine::general_purpose::STANDARD
                    .decode(text().trim())
                    .map_err(|e| format!("expected base64-encoded GZIP: {e}"))?;
                &decoded
            };
            Ok(gzip_decompress(compressed)?)
        }
        Op::SmartDecode => smart_decode_bytes(input),
        Op::Hash(spec) => Ok(hash_list::digest_hex(spec, input).map(String::into_bytes)?),
        Op::Md5 => Ok(md5_hex(input.to_vec()).into_bytes()),
        Op::Sha1 => Ok(sha1_hex(input.to_vec()).into_bytes()),
        Op::Sha256 => Ok(sha256_hex(input.to_vec()).into_bytes()),
        _ => Ok(apply(op, &text()).map(String::into_bytes)?),
    }
}

/// Why a Decoder operation could not run, in words for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError(pub String);

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DecodeError {}

impl From<String> for DecodeError {
    fn from(reason: String) -> Self {
        DecodeError(reason)
    }
}

impl From<&str> for DecodeError {
    fn from(reason: &str) -> Self {
        DecodeError(reason.to_string())
    }
}

/// Apply `ops` in order, left to right, as the Decoder's chain does (F-02); the
/// first failure aborts and names the 1-based step.
pub fn pipeline(input: &str, ops: &[Op]) -> Result<String, String> {
    let mut current = input.to_string();
    for (idx, op) in ops.iter().enumerate() {
        current = apply(*op, &current).map_err(|e| format!("step {} ({op:?}): {e}", idx + 1))?;
    }
    Ok(current)
}

/// The fixed operations by their command-line names (the Decoder's
/// Encode as / Decode as / Hash menus). The 82 hash menu entries are not
/// listed here: `parse_op` reads them as `hash:LABEL`.
pub const OP_NAMES: &[(&str, Op)] = &[
    ("url-encode", Op::UrlEncode),
    ("url-decode", Op::UrlDecode),
    ("html-encode", Op::HtmlEncode),
    ("html-decode", Op::HtmlDecode),
    ("base64-encode", Op::Base64Encode),
    ("base64-decode", Op::Base64Decode),
    ("ascii-hex-encode", Op::AsciiHexEncode),
    ("ascii-hex-decode", Op::AsciiHexDecode),
    ("hex-encode", Op::HexEncode),
    ("hex-decode", Op::HexDecode),
    ("octal-encode", Op::OctalEncode),
    ("octal-decode", Op::OctalDecode),
    ("binary-encode", Op::BinaryEncode),
    ("binary-decode", Op::BinaryDecode),
    ("gzip-encode", Op::GzipEncode),
    ("gzip-decode", Op::GzipDecode),
    ("rot13", Op::Rot13),
    ("md5", Op::Md5),
    ("sha1", Op::Sha1),
    ("sha256", Op::Sha256),
    ("sha512", Op::Sha512),
    ("smart-decode", Op::SmartDecode),
];

/// The command-line name of an operation: what [`parse_op`] reads.
pub fn op_name(op: Op) -> String {
    match op {
        Op::Hash(spec) => format!("hash:{}", spec.label),
        _ => OP_NAMES
            .iter()
            .find(|(_, o)| *o == op)
            .map(|(name, _)| (*name).to_string())
            .unwrap_or_default(),
    }
}

/// An operation by its command-line name: one of `OP_NAMES`, or
/// `hash:LABEL` for an entry of Burp's Hash menu (`hash:SHA-384`). Names are
/// case-insensitive. `None` for anything else.
pub fn parse_op(name: &str) -> Option<Op> {
    let name = name.trim();
    if let Some((_, op)) = OP_NAMES.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)) {
        return Some(*op);
    }
    let (prefix, label) = name.split_once(':')?;
    if !prefix.eq_ignore_ascii_case("hash") {
        return None;
    }
    let label = label.trim();
    hash_menu_ops()
        .into_iter()
        .find(|op| matches!(op, Op::Hash(spec) if spec.label.eq_ignore_ascii_case(label)))
}

/// The Decoder's Hash dropdown in Burp's measured order (82 entries).
pub fn hash_menu_ops() -> Vec<Op> {
    hash_list::MENU.iter().map(Op::Hash).collect()
}

// ---------- URL ----------

fn url_encode(input: &str) -> String {
    url_encode_bytes(input.as_bytes())
}

/// Decoder > Encode as > URL: every byte as a lowercase `%xx` escape,
/// letters and digits included, as Burp's Decoder does (#894, captured in
/// Burp Suite Professional 2026.7.3: ` !"#` gives `%20%21%22%23`).
fn url_encode_bytes(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input {
        out.push_str(&format!("%{b:02x}"));
    }
    out
}

/// Decode `%XX` escapes, `+` as a space; a malformed escape is kept verbatim, as
/// Burp does: a body is data, not a syntax error.
fn url_decode(input: &str) -> String {
    String::from_utf8_lossy(&url_decode_bytes(input.as_bytes())).into_owned()
}

/// [`url_decode`] keeping the decoded bytes exactly (#958).
fn url_decode_bytes(bytes: &[u8]) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16);
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escape = if bytes[i] == b'%' && i + 2 < bytes.len() {
            match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                (Some(hi), Some(lo)) => Some((hi * 16 + lo) as u8),
                _ => None,
            }
        } else {
            None
        };
        match escape {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None if bytes[i] == b'+' => {
                out.push(b' ');
                i += 1;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    out
}

// ---------- Base64 (strict wrapper around util) ----------

/// `util::b64_decode` skips what it does not recognise — right for a header value,
/// wrong for the Decoder, where `SGVsbG8` (unpadded) must be an error, not a silent
/// short decode.  Validate the shape first, then decode.
fn base64_decode(input: &str) -> Result<String, String> {
    base64_decode_bytes(input)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .map_err(|e| e.0)
}

/// [`base64_decode`] keeping the decoded bytes exactly (#958).
fn base64_decode_bytes(input: &str) -> Result<Vec<u8>, DecodeError> {
    let cleaned: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(4) {
        return Err(DecodeError(format!(
            "base64 input must be non-empty and a multiple of 4 bytes long (got {})",
            cleaned.len()
        )));
    }
    let body = cleaned.trim_end_matches('=');
    if cleaned.len() - body.len() > 2 {
        return Err("more than two base64 padding characters".into());
    }
    if body.contains('=')
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    {
        return Err("not a base64 character or misplaced padding".into());
    }
    Ok(util::b64_decode(&cleaned)?)
}

// ---------- ASCII hex ----------

fn ascii_hex_encode(input: &str) -> String {
    ascii_hex_encode_bytes(input.as_bytes())
}

fn ascii_hex_encode_bytes(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 4);
    for &b in input {
        out.push_str(&format!("\\x{b:02x}"));
    }
    out
}

/// Parse hex bytes written either as bare pairs ("68656c6c6f") or as `\xNN`
/// escapes. Bare input scans for pairs and passes everything else through
/// with no error: "4 1" stays "4 1", "414" becomes "A4", and pairing
/// re-aligns after every non-pair byte, a greedy rescan rather than fixed
/// positions (qa/decoder-r1c). Escapes stay strict and never mix with bare
/// pairs. A passed-through character becomes its single byte up to U+00FF
/// (U+00A0 -> 0xa0), its UTF-8 bytes above; a String cannot hold a lone
/// high byte, so the lossy conversion below shows U+FFFD there and
/// byte-exactness is not claimed.
fn ascii_hex_decode(input: &str) -> Result<String, String> {
    ascii_hex_decode_bytes(input)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .map_err(|e| e.0)
}

/// [`ascii_hex_decode`] keeping the decoded bytes exactly (#958): "a0"
/// is the single byte 0xa0.
fn ascii_hex_decode_bytes(input: &str) -> Result<Vec<u8>, DecodeError> {
    // Streaming over char_indices with a cloned lookahead: no per-character
    // table of the whole input (#983).
    let mut out: Vec<u8> = Vec::with_capacity(input.len() / 2);
    // False: bare pairs. True: \xNN escapes. Set by the first item.
    let mut escapes: Option<bool> = None;
    let mut it = input.char_indices();
    while let Some((at, c)) = it.next() {
        if c == '\\' && matches!(it.clone().next(), Some((_, 'x')) | Some((_, 'X'))) {
            if escapes == Some(false) {
                return Err(DecodeError(format!(
                    "mixed bare hex pairs and \\xNN escapes at byte {at}"
                )));
            }
            escapes = Some(true);
            it.next(); // the 'x'
            let mut value = 0u32;
            for _ in 0..2 {
                match it.next() {
                    Some((off, d)) => {
                        value = value * 16
                            + d.to_digit(16)
                                .ok_or_else(|| format!("not a hex digit at byte {off}"))?;
                    }
                    None => {
                        return Err(DecodeError(format!("truncated \\xNN escape at byte {at}")));
                    }
                }
            }
            out.push(value as u8);
            continue;
        }
        if escapes == Some(true) {
            // Whitespace between escapes is ignored, anything else errors.
            if c.is_ascii_whitespace() {
                continue;
            }
            return Err(DecodeError(format!(
                "mixed bare hex pairs and \\xNN escapes at byte {at}"
            )));
        }
        if escapes.is_none() && c.is_ascii_whitespace() {
            // Leading whitespace before the first item does not pick a form.
            continue;
        }
        escapes = Some(false);
        let pair = match (c.to_digit(16), it.clone().next()) {
            (Some(high), Some((_, d))) => d.to_digit(16).map(|low| high * 16 + low),
            _ => None,
        };
        if let Some(byte) = pair {
            out.push(byte as u8);
            it.next();
        } else {
            // Pass through: one byte up to U+00FF, UTF-8 bytes above.
            let mut buf = [0u8; 4];
            let text = c.encode_utf8(&mut buf);
            if text.len() == 1 || (c as u32) <= 0xFF {
                out.push(c as u8);
            } else {
                out.extend_from_slice(text.as_bytes());
            }
        }
    }
    if out.is_empty() {
        return Err("no hex bytes found".into());
    }
    Ok(out)
}

/// Reference Hex encode (qa/decoder-r1b): parse the leading run of
/// ASCII decimal digits as an integer and show it as lowercase hex
/// with no `0x` prefix and no leading zeros; everything after the run
/// passes through unchanged. With no leading digits the input is
/// unchanged. This never errors. A run beyond u64 is left unchanged:
/// Hex decode reads at most u64 (#948), so a larger run, which could not be
/// decoded back, keeps the octal/binary convention of overflowing input
/// (#986; the reference behavior past 64 bits is unpinned).
fn hex_encode_number(input: &str) -> String {
    let digits = input.len() - input.trim_start_matches(|b: char| b.is_ascii_digit()).len();
    let (run, rest) = input.split_at(digits);
    if run.is_empty() {
        return input.to_string();
    }
    match run.parse::<u64>() {
        Ok(value) => format!("{value:x}{rest}"),
        Err(_) => input.to_string(),
    }
}

// ---------- Octal / Binary ----------
// Measured against real Burp Community 2026.11.2: these are NUMERIC radix
// conversions over runs of digits in the text, not byte encoders. Everything
// outside a matching digit run is preserved verbatim ("Hi" encodes to "Hi";
// decoding "\\110\\151" keeps the slashes: "\\72\\105").

/// Rewrite every maximal run of digits valid in `radix_in`, converting each
/// run's value to `radix_out` (no padding, no separators). A run whose value
/// overflows u128 is left unchanged, as is all non-run text.
fn convert_digit_runs(input: &str, radix_in: u32, radix_out: u32) -> String {
    let bytes = input.as_bytes();
    let valid = |b: u8| b.is_ascii_digit() && u32::from(b - b'0') < radix_in;
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if !valid(bytes[i]) {
            let start = i;
            while i < bytes.len() && !valid(bytes[i]) {
                i += 1;
            }
            // ASCII digit boundaries are also UTF-8 boundaries. Copy the
            // original slice, never reinterpret individual UTF-8 bytes.
            out.push_str(&input[start..i]);
            continue;
        }
        let start = i;
        while i < bytes.len() && valid(bytes[i]) {
            i += 1;
        }
        let run = &input[start..i];
        match u128::from_str_radix(run, radix_in) {
            Ok(value) => {
                let converted = match radix_out {
                    2 => format!("{value:b}"),
                    8 => format!("{value:o}"),
                    _ => value.to_string(),
                };
                out.push_str(&converted);
            }
            Err(_) => out.push_str(run),
        }
    }
    out
}

fn octal_encode(input: &str) -> String {
    convert_digit_runs(input, 10, 8)
}

fn octal_decode(input: &str) -> Result<String, String> {
    Ok(convert_digit_runs(input, 8, 10))
}

fn binary_encode(input: &str) -> String {
    convert_digit_runs(input, 10, 2)
}

fn binary_decode(input: &str) -> Result<String, String> {
    Ok(convert_digit_runs(input, 2, 10))
}

// ---------- GZIP ----------

/// How gzip data begins: the two magic bytes and "deflate", the only method.
const GZIP_MARK: [u8; 3] = [0x1f, 0x8b, 0x08];

/// Largest output a GZIP decode may produce (a zip bomb must not grow without
/// bound; matches the proxy codec's per-body cap of 64 MiB).
const MAX_GZIP_DECODE: u64 = 64 * 1024 * 1024;

fn gzip_compress(data: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(data)
        .map_err(|e| format!("gzip encode failed: {e}"))?;
    encoder
        .finish()
        .map_err(|e| format!("gzip encode failed: {e}"))
}

fn gzip_encode(input: &str) -> Result<String, String> {
    gzip_compress(input.as_bytes()).map(|compressed| util::b64_encode(&compressed))
}

fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    gzip_decompress_limited(data, MAX_GZIP_DECODE)
}

fn gzip_decompress_limited(data: &[u8], limit: u64) -> Result<Vec<u8>, String> {
    use webprobe_support::gzip::GunzipError;
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    match webprobe_support::gzip::gunzip(data, limit) {
        // The panel has no place for a remark, and what there is of a cut-off
        // text is more use than nothing.
        Ok(read) => Ok(read.data),
        Err(GunzipError::Damaged(e)) => Err(format!("not gzip data: {e}")),
        Err(GunzipError::TooLarge) => Err("gzip output too large".into()),
    }
}

/// Decode only standard base64-wrapped GZIP, never legacy lossy binary text.
/// The text panel cannot represent arbitrary bytes, so invalid UTF-8 is an
/// explicit error. The byte codec above remains lossless for arbitrary bytes.
fn gzip_decode(input: &str) -> Result<String, String> {
    use base64::Engine;
    let compressed = base64::engine::general_purpose::STANDARD
        .decode(input)
        .map_err(|e| format!("expected base64-encoded GZIP: {e}"))?;
    let out = gzip_decompress(&compressed)?;
    String::from_utf8(out).map_err(|_| "GZIP output is not UTF-8 text".into())
}

// ---------- ROT13 ----------

fn rot13(input: &str) -> String {
    input
        .chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a' + 13) % 26) + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A' + 13) % 26) + b'A') as char,
            other => other,
        })
        .collect()
}

// ---------- Digests ----------
// RFC 1321 (MD5), RFC 3174 (SHA-1), FIPS 180-4 (SHA-256 / SHA-512).  Written out
// rather than pulled from a crate: Cargo.toml carries no digest crate, and one
// small testable implementation beats a new dependency for four fixed vectors.

/// 0x80 terminator, zeros to `block - len_bytes`, then the `len_bytes`-byte
/// big-endian bit length (8 for SHA-1/256, 16 for SHA-512; MD5 pads itself).
/// Pads `data` in place: a caller that owns its bytes hands them over, so
/// hashing makes no second full-size copy (review of #1092).
fn pad_be(mut data: Vec<u8>, block: usize, len_bytes: usize) -> Vec<u8> {
    let len = data.len();
    data.push(0x80);
    while data.len() % block != block - len_bytes {
        data.push(0);
    }
    let bits = (len as u128).wrapping_mul(8).to_be_bytes();
    data.extend_from_slice(&bits[16 - len_bytes..]);
    data
}

/// The lowercase hex digest of `data` for a hash op (MD5, SHA-1, SHA-256);
/// None for any other op. For a caller that hashes bytes rather than the
/// UTF-8 of a string: Intruder's Hash rule hashes one byte per character
/// (#907).
pub fn hash_bytes_hex(op: Op, data: Vec<u8>) -> Option<String> {
    match op {
        Op::Md5 => Some(md5_hex(data)),
        Op::Sha1 => Some(sha1_hex(data)),
        Op::Sha256 => Some(sha256_hex(data)),
        _ => None,
    }
}

fn md5_hex(input: Vec<u8>) -> String {
    let len = input.len();
    let mut data = input;
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&(len as u64).wrapping_mul(8).to_le_bytes());
    // K[i] = floor(|sin(i+1)| * 2^32): derived rather than tabulated.
    let k: Vec<u32> = (0..64)
        .map(|i| ((i as f64 + 1.0).sin().abs() * 4_294_967_296.0) as u32)
        .collect();
    // One shift table per round: round `i / 16` uses entries `(i / 16) * 4 ..+ 4`.
    const S: [u32; 16] = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
    let mut h: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    for block in data.as_chunks::<64>().0 {
        let m: Vec<u32> = (0..16)
            .map(|i| u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap()))
            .collect();
        let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let sum = a.wrapping_add(f).wrapping_add(k[i]).wrapping_add(m[g]);
            let saved = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(S[(i % 4) + (i / 16) * 4]));
            a = saved;
        }
        h = [
            h[0].wrapping_add(a),
            h[1].wrapping_add(b),
            h[2].wrapping_add(c),
            h[3].wrapping_add(d),
        ];
    }
    // MD5 serialises each state word little-endian.
    h.iter()
        .flat_map(|w| w.to_le_bytes())
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn sha1_hex(input: Vec<u8>) -> String {
    let data = pad_be(input, 64, 8);
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    for block in data.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, chunk) in block.as_chunks::<4>().0.iter().take(16).enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5a82_7999),
                1 => (b ^ c ^ d, 0x6ed9_eba1),
                2 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h = [
            h[0].wrapping_add(a),
            h[1].wrapping_add(b),
            h[2].wrapping_add(c),
            h[3].wrapping_add(d),
            h[4].wrapping_add(e),
        ];
    }
    h.iter().map(|w| format!("{w:08x}")).collect()
}

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_hex(input: Vec<u8>) -> String {
    let data = pad_be(input, 64, 8);
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    for block in data.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().take(16).enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h = [
            h[0].wrapping_add(a),
            h[1].wrapping_add(b),
            h[2].wrapping_add(c),
            h[3].wrapping_add(d),
            h[4].wrapping_add(e),
            h[5].wrapping_add(f),
            h[6].wrapping_add(g),
            h[7].wrapping_add(hh),
        ];
    }
    h.iter().map(|w| format!("{w:08x}")).collect()
}

const K512: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

fn sha512_hex(input: &str) -> String {
    let data = pad_be(input.as_bytes().to_vec(), 128, 16);
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    for block in data.as_chunks::<128>().0 {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K512[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h = [
            h[0].wrapping_add(a),
            h[1].wrapping_add(b),
            h[2].wrapping_add(c),
            h[3].wrapping_add(d),
            h[4].wrapping_add(e),
            h[5].wrapping_add(f),
            h[6].wrapping_add(g),
            h[7].wrapping_add(hh),
        ];
    }
    h.iter().map(|w| format!("{w:016x}")).collect()
}

// ---------- Smart decode ----------

/// Undo the one encoding layer Smart Decode guesses at.
///
/// Fixed order — gzip, URL, HTML, Base64, hex. Raw gzip data says what it is,
/// and is checked by unpacking it. An escape says what it is, so text with
/// `%2F` or `&lt;` anywhere in it has a layer, as a query string or a page has
/// (`a+b` alone is left as it is: the `+` may be a plus). Base64 and hex look like
/// words, so these are accepted only when they re-encode to exactly the input and
/// decode to valid, non-empty UTF-8 or to gzip that unpacks, which rejects inputs
/// such as `deadbeef` (valid hex, non-text bytes).
fn smart_decode(input: &str) -> Result<String, String> {
    let bytes = smart_decode_bytes(input.as_bytes()).map_err(|e| e.0)?;
    String::from_utf8(bytes).map_err(|_| "the decoded bytes are not UTF-8 text".into())
}

/// [`smart_decode`] on bytes, for what a gzip layer holds.
fn smart_decode_bytes(input: &[u8]) -> Result<Vec<u8>, DecodeError> {
    if input.is_empty() {
        return Err("nothing to decode".into());
    }
    // The reason never repeats the input: it may be a secret, and the message
    // goes to logs and terminals.
    smart_layer(input)
        .map(|(_, bytes)| bytes)
        .ok_or_else(|| DecodeError("no decoder layer recognised".into()))
}

/// Whether `input` has a `%XX` and every `%` in it starts one, so that `100% of`
/// is no encoding and `100%25 of` is.
fn has_url_escape(input: &[u8]) -> bool {
    let mut parts = input.split(|&b| b == b'%').skip(1).peekable();
    parts.peek().is_some()
        && parts.all(|after| {
            (after.first_chunk::<2>()).is_some_and(|x| x.iter().all(u8::is_ascii_hexdigit))
        })
}

/// Whether `bytes` are text, or gzip that unpacks: what a layer may give.
fn is_text_or_gzip(bytes: &[u8]) -> bool {
    if bytes.starts_with(&GZIP_MARK) {
        return gzip_decompress(bytes).is_ok();
    }
    std::str::from_utf8(bytes).is_ok()
}

/// The layer Smart decode sees on the outside of `input`: the operation that
/// undoes it, and the bytes inside.
fn smart_layer(input: &[u8]) -> Option<(Op, Vec<u8>)> {
    if input.starts_with(&GZIP_MARK) {
        // Damaged or cut-off data is no layer, and the limit Gzip decode holds
        // to holds here too.
        return Some((Op::GzipDecode, gzip_decompress(input).ok()?));
    }

    if has_url_escape(input) {
        return Some((Op::UrlDecode, url_decode_bytes(input)));
    }

    // HTML decode reads text, and a byte that is not text has no entity in it.
    let text = String::from_utf8_lossy(input);
    let html = util::html_decode(&text);
    if html != text.as_ref() {
        return Some((Op::HtmlDecode, html.into_bytes()));
    }

    let cleaned: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let b64_shaped = !cleaned.is_empty()
        && cleaned.len().is_multiple_of(4)
        && cleaned
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    if b64_shaped
        && let Ok(bytes) = util::b64_decode(&cleaned)
        && is_text_or_gzip(&bytes)
        && !bytes.is_empty()
        && bytes != text.as_bytes()
        && util::b64_encode(&bytes) == cleaned
    {
        return Some((Op::Base64Decode, bytes));
    }

    if text.len() >= 2
        && text.len().is_multiple_of(2)
        && text.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(bytes) = util::hex_decode(&text)
        && is_text_or_gzip(&bytes)
        && !bytes.is_empty()
        && bytes != text.as_bytes()
        && util::hex_encode(&bytes) == text.to_ascii_lowercase()
    {
        return Some((Op::AsciiHexDecode, bytes));
    }

    None
}

/// The most layers [`smart_layers`] undoes.
pub const MAX_LAYERS: usize = 8;

/// Undo encoding layers one after the other, as long as Smart decode sees
/// one: each with the operation that undid it and the bytes it gave. Empty
/// when there is none.
///
/// The user asked for the first layer. The next ones are taken only when
/// they cannot well be chance: a short word or a number that happens to be
/// valid Base64 or hex is the text that was looked for.
pub fn smart_layers(input: &[u8]) -> Vec<(Op, Vec<u8>)> {
    let mut layers: Vec<(Op, Vec<u8>)> = Vec::new();
    while layers.len() < MAX_LAYERS {
        let from = layers.last().map_or(input, |(_, bytes)| bytes.as_slice());
        let Some((op, bytes)) = smart_layer(from) else {
            break;
        };
        if !layers.is_empty() && !is_sure(op, from, &bytes) {
            break;
        }
        layers.push((op, bytes));
    }
    layers
}

/// Whether `op` on `from` undid an encoding and not a coincidence.
fn is_sure(op: Op, from: &[u8], made: &[u8]) -> bool {
    // Gzip that unpacked is no chance, whatever it held.
    let readable = || {
        made.starts_with(&GZIP_MARK)
            || std::str::from_utf8(made).is_ok_and(|text| {
                text.chars()
                    .all(|c| !c.is_control() || matches!(c, '\r' | '\n' | '\t'))
            })
    };
    match op {
        Op::Base64Decode => from.len() >= 8 && readable(),
        Op::AsciiHexDecode => from.len() >= 8 && !from.iter().all(u8::is_ascii_digit) && readable(),
        // It reads text: other bytes would not come through whole.
        Op::HtmlDecode => std::str::from_utf8(from).is_ok(),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    /// #958 acceptance: Base64 "oA==" decodes to the single byte 0xa0 and
    /// encodes back to "oA=="; URL and ASCII hex keep lone high bytes too.
    #[test]
    fn byte_stages_keep_lone_non_utf8_bytes() {
        let b = super::apply_bytes(super::Op::Base64Decode, b"oA==").unwrap();
        assert_eq!(b, [0xa0]);
        assert_eq!(
            super::apply_bytes(super::Op::Base64Encode, &b).unwrap(),
            b"oA=="
        );
        assert_eq!(
            super::apply_bytes(super::Op::UrlDecode, b"%a0x").unwrap(),
            [0xa0, b'x']
        );
        assert_eq!(
            super::apply_bytes(super::Op::UrlEncode, &[0xa0]).unwrap(),
            b"%a0"
        );
        assert_eq!(
            super::apply_bytes(super::Op::AsciiHexDecode, b"a0").unwrap(),
            [0xa0]
        );
        assert_eq!(
            super::apply_bytes(super::Op::AsciiHexEncode, &[0xa0]).unwrap(),
            b"\\xa0"
        );
        let gz = super::apply_bytes(super::Op::GzipEncode, &[0xa0, 0xff]).unwrap();
        assert_eq!(
            super::apply_bytes(super::Op::GzipDecode, &gz).unwrap(),
            [0xa0, 0xff]
        );
        assert_eq!(
            super::apply_bytes(super::Op::Md5, &[0xa0]).unwrap(),
            super::md5_hex(vec![0xa0]).into_bytes()
        );
        // The text operations read UTF-8 text as before.
        assert_eq!(
            super::apply_bytes(super::Op::Rot13, b"abc").unwrap(),
            b"nop"
        );
        // The text API is unchanged.
        assert_eq!(super::apply(super::Op::Base64Decode, "aGk=").unwrap(), "hi");
    }
    /// #986: Hex encode only converts runs that Hex decode can read back.
    #[test]
    fn hex_encode_leaves_runs_above_u64_unchanged() {
        assert_eq!(hex_encode_number("255abc"), "ffabc");
        // u64::MAX round trips through decode; one more is left as typed.
        assert_eq!(
            hex_encode_number("18446744073709551615"),
            "ffffffffffffffff"
        );
        assert_eq!(
            hex_encode_number("18446744073709551616 x"),
            "18446744073709551616 x"
        );
        assert_eq!(
            hex_encode_number("340282366920938463463374607431768211455"),
            "340282366920938463463374607431768211455"
        );
    }

    use super::*;

    #[test]
    fn base64_vectors_and_rejects() {
        assert_eq!(
            apply(Op::Base64Encode, "Hello, World!").unwrap(),
            "SGVsbG8sIFdvcmxkIQ=="
        );
        assert_eq!(apply(Op::Base64Encode, "a").unwrap(), "YQ==");
        assert_eq!(apply(Op::Base64Encode, "ab").unwrap(), "YWI=");
        assert_eq!(
            apply(Op::Base64Decode, "SGVsbG8sIFdvcmxkIQ==").unwrap(),
            "Hello, World!"
        );
        assert_eq!(apply(Op::Base64Decode, "Y Q = =").unwrap(), "a");
        assert!(
            apply(Op::Base64Decode, "SGVsbG8").is_err(),
            "unpadded length"
        );
        assert!(apply(Op::Base64Decode, "====").is_err(), "only padding");
        assert!(apply(Op::Base64Decode, "").is_err(), "empty input");
        assert!(
            apply(Op::Base64Decode, "not base64!!").is_err(),
            "bad character"
        );
    }

    #[test]
    fn url_encode_and_decode() {
        assert_eq!(apply(Op::UrlEncode, "a b").unwrap(), "%61%20%62");
        assert_eq!(apply(Op::UrlEncode, "AZ~").unwrap(), "%41%5a%7e");
        assert_eq!(apply(Op::UrlDecode, "a%20b%26c%3Dd").unwrap(), "a b&c=d");
        assert_eq!(apply(Op::UrlDecode, "a+b").unwrap(), "a b");
        assert_eq!(apply(Op::UrlDecode, "%e2%82%ac").unwrap(), "\u{20ac}");
        assert_eq!(apply(Op::UrlDecode, "%zz").unwrap(), "%zz"); // malformed escape kept
    }

    /// Burp Suite Professional 2026.7.3, Decoder, 2026-12-09 (#894): the
    /// ASCII part of the capture. Burp's text editor stores `é` as one byte
    /// (`%e9`); WebProbe's text is UTF-8, so that byte differs by text model,
    /// not by encoder.
    #[test]
    fn url_encode_matches_burps_decoder() {
        assert_eq!(
            apply(Op::UrlEncode, " !\"#$%&'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~").unwrap(),
            "%20%21%22%23%24%25%26%27%28%29%2a%2b%2c%2d%2e%2f%30%39%3a%3b%3c%3d%3e%3f%40%41%5a%5b%5c%5d%5e%5f%60%61%7a%7b%7c%7d%7e"
        );
        assert_eq!(apply(Op::SmartDecode, "a%20b%26c%3Dd").unwrap(), "a b&c=d");
        assert_eq!(apply(Op::SmartDecode, "%61%20%62").unwrap(), "a b");
    }

    #[test]
    fn html_encode_and_decode() {
        assert_eq!(
            apply(Op::HtmlEncode, "<a href=\"x\">&'").unwrap(),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
        assert_eq!(apply(Op::HtmlDecode, "&lt;b&gt;").unwrap(), "<b>");
        assert_eq!(apply(Op::HtmlDecode, "&#65;&#x42;").unwrap(), "AB");
        let raw = "Tom & Jerry <3 \"quoted\"";
        assert_eq!(
            apply(Op::HtmlDecode, &apply(Op::HtmlEncode, raw).unwrap()).unwrap(),
            raw
        );
    }

    #[test]
    fn ascii_hex_and_hex() {
        assert_eq!(apply(Op::AsciiHexEncode, "AB").unwrap(), "\\x41\\x42");
        assert_eq!(apply(Op::AsciiHexDecode, "\\x41\\x42").unwrap(), "AB");
        assert_eq!(apply(Op::AsciiHexDecode, "\\x41 \\x42").unwrap(), "AB");
        assert_eq!(apply(Op::AsciiHexDecode, "41").unwrap(), "A");
        assert_eq!(apply(Op::AsciiHexDecode, "68656c6c6f").unwrap(), "hello");
        assert_eq!(apply(Op::AsciiHexDecode, "776f726c64").unwrap(), "world");
        // qa/decoder-r1c probes C-E: an odd trailing digit and non-hex
        // text pass through instead of erroring.
        assert_eq!(apply(Op::AsciiHexDecode, "414").unwrap(), "A4");
        assert_eq!(apply(Op::AsciiHexDecode, "41zz").unwrap(), "Azz");
        let err = apply(Op::AsciiHexDecode, "41\\x42").unwrap_err();
        assert!(err.contains("mixed"), "bare then escape is rejected: {err}");
        let err = apply(Op::AsciiHexDecode, "\\x4141").unwrap_err();
        assert!(err.contains("mixed"), "escape then bare is rejected: {err}");
        assert!(apply(Op::AsciiHexDecode, "\\x4").is_err(), "truncated");
        assert!(apply(Op::AsciiHexDecode, "\\xzz").is_err(), "not hex");
        // Hex encode converts a leading decimal run; "AB" has none,
        // so it passes through unchanged (qa/decoder-r1b).
        assert_eq!(apply(Op::HexEncode, "AB").unwrap(), "AB");
        // Hex decode reads one hexadecimal integer and shows its decimal
        // value; pairs-as-bytes lives in ASCII hex decode.
        assert_eq!(apply(Op::HexDecode, "4142").unwrap(), "16706");
        assert_eq!(apply(Op::HexDecode, "68656c6c6f").unwrap(), "448378203247");
        assert_eq!(apply(Op::HexDecode, "776f726c64").unwrap(), "512970878052");
        assert_eq!(
            apply(Op::HexDecode, "ffffffffffffffff").unwrap(),
            "18446744073709551615"
        );
        assert!(
            apply(Op::HexDecode, "10000000000000000").is_err(),
            "above u64"
        );
        assert!(apply(Op::HexDecode, "41 42").is_err(), "not one integer");
        assert!(apply(Op::HexDecode, "zz").is_err(), "not hex");
        let err = apply(Op::HexDecode, "  zz").unwrap_err();
        assert!(
            err.contains("byte 2"),
            "offsets count the original input, not the trimmed slice: {err}"
        );
    }

    #[test]
    fn ascii_hex_bare_pairs_scan_and_pass_the_rest_through() {
        // qa/decoder-r1c: bare input scans for hex pairs and passes
        // everything else through byte-for-byte, with no error.
        // Probe A: separated lone digits are not a pair.
        assert_eq!(apply(Op::AsciiHexDecode, "4 1").unwrap(), "4 1");
        // Probe F: a trailing space passes through as byte 0x20.
        assert_eq!(apply(Op::AsciiHexDecode, "41 ").unwrap(), "A ");
        // Probes G and H: pairing re-aligns after any non-hex byte
        // (greedy rescan, not fixed positions).
        assert_eq!(apply(Op::AsciiHexDecode, "4z41").unwrap(), "4zA");
        assert_eq!(apply(Op::AsciiHexDecode, "z41").unwrap(), "zA");
        // Probe B: U+00A0 passes through as the raw byte 0xa0. A String
        // cannot hold that lone byte, so the existing lossy path carries
        // it as U+FFFD; byte-exactness is not claimed.
        assert_eq!(
            apply(Op::AsciiHexDecode, "41\u{a0}42").unwrap(),
            "A\u{fffd}B"
        );
    }

    #[test]
    fn hex_encode_converts_a_leading_decimal_run() {
        // qa/decoder-r1b: Hex encode parses the leading run of ASCII
        // decimal digits and shows it as lowercase hex; the rest of the
        // input passes through unchanged, and no error is surfaced.
        // Probe A: exact inverse of the r1 decode probe.
        assert_eq!(apply(Op::HexEncode, "448378203247").unwrap(), "68656c6c6f");
        // Probes C and G: the remainder passes through unchanged.
        assert_eq!(apply(Op::HexEncode, "12abc").unwrap(), "cabc");
        assert_eq!(apply(Op::HexEncode, "120abc").unwrap(), "78abc");
        // Probe D: `0x` is not special-cased; the leading run is `0`.
        assert_eq!(apply(Op::HexEncode, "0x1F").unwrap(), "0x1F");
        // Probe E: zero stays zero.
        assert_eq!(apply(Op::HexEncode, "0").unwrap(), "0");
        // Probe F: a leading minus sign is not part of the integer.
        assert_eq!(apply(Op::HexEncode, "-5").unwrap(), "-5");
        // Probe H: leading zeros are accepted and dropped (decimal).
        assert_eq!(apply(Op::HexEncode, "0123").unwrap(), "7b");
        // Probe B: no leading digit run, input unchanged, no error.
        assert_eq!(apply(Op::HexEncode, "hello").unwrap(), "hello");
    }

    #[test]
    fn rot13_maps_ascii_letters() {
        assert_eq!(apply(Op::Rot13, "Hello, World!").unwrap(), "Uryyb, Jbeyq!");
        assert_eq!(apply(Op::Rot13, "Uryyb, Jbeyq!").unwrap(), "Hello, World!");
        assert_eq!(apply(Op::Rot13, "n").unwrap(), "a");
        assert_eq!(apply(Op::Rot13, "123 !?").unwrap(), "123 !?");
    }

    #[test]
    fn digest_known_vectors() {
        for (op, want) in [
            (Op::Md5, "900150983cd24fb0d6963f7d28e17f72"),
            (Op::Sha1, "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                Op::Sha256,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                Op::Sha512,
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                          2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            ),
        ] {
            assert_eq!(apply(op, "abc").unwrap(), want, "{op:?}");
        }
    }

    #[test]
    fn digest_padding_boundaries() {
        // 55/56 straddle the 64-byte block edge, 111/112 the 128-byte one.
        for (op, input, want) in [
            (Op::Md5, String::new(), "d41d8cd98f00b204e9800998ecf8427e"),
            (
                Op::Sha256,
                String::new(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (Op::Md5, "a".repeat(55), "ef1772b6dff9a122358552954ad0df65"),
            (
                Op::Sha256,
                "a".repeat(56),
                "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
            ),
            (
                Op::Sha512,
                "a".repeat(111),
                "fa9121c7b32b9e01733d034cfc78cbf67f926c7ed83e82200ef86818196921760b4be\
                                               ff48404df811b953828274461673c68d04e297b0eb7b2b4d60fc6b566a2",
            ),
        ] {
            assert_eq!(
                apply(op, &input).unwrap(),
                want,
                "{op:?} len {}",
                input.len()
            );
        }
    }

    #[test]
    fn smart_decode_picks_one_layer() {
        assert_eq!(apply(Op::SmartDecode, "a%20b").unwrap(), "a b");
        assert_eq!(apply(Op::SmartDecode, "&lt;b&gt;").unwrap(), "<b>");
        assert_eq!(apply(Op::SmartDecode, "SGVsbG8=").unwrap(), "Hello");
        assert_eq!(apply(Op::SmartDecode, "414243").unwrap(), "ABC");
        assert!(apply(Op::SmartDecode, "plain text").is_err());
        assert!(
            apply(Op::SmartDecode, "deadbeef").is_err(),
            "hex of non-UTF-8 bytes"
        );
        assert!(
            apply(Op::SmartDecode, "a+b").is_err(),
            "the + may be a plus"
        );
        assert!(apply(Op::SmartDecode, "").is_err());
        assert!(apply(Op::SmartDecode, "100% of %41").is_err());
        // Text around the escapes, as in a query string and in a page.
        assert_eq!(
            apply(Op::SmartDecode, "to=https%3A%2F%2Fa.test%2f&x=1").unwrap(),
            "to=https://a.test/&x=1"
        );
        assert_eq!(
            apply(Op::SmartDecode, "<p title=\"x\">caf&eacute; &#8364;5</p>").unwrap(),
            "<p title=\"x\">café €5</p>"
        );
    }

    #[test]
    fn smart_layers_go_on_until_the_text() {
        let ops = |input: &str| {
            smart_layers(input.as_bytes())
                .into_iter()
                .map(|(op, _)| op)
                .collect::<Vec<_>>()
        };
        let input = pipeline(
            "user=admin&id=7",
            &[Op::AsciiHexEncode, Op::Base64Encode, Op::UrlEncode],
        );
        // Escapes such as \\x41 are not a layer Smart decode reads (#925).
        assert_eq!(ops(&input.unwrap()), [Op::UrlDecode, Op::Base64Decode]);
        let hex = util::hex_encode(b"user=admin");
        let layers = smart_layers(util::b64_encode(hex.as_bytes()).as_bytes());
        assert_eq!(
            layers,
            [
                (Op::Base64Decode, hex.into_bytes()),
                (Op::AsciiHexDecode, b"user=admin".to_vec())
            ]
        );
        assert!(smart_layers(b"plain text").is_empty());
        assert!(smart_layers(b"").is_empty());
    }

    #[test]
    fn smart_layers_stop_at_a_word_or_a_number() {
        // The number is valid hex of text, and the word valid Base64 of text.
        for inner in ["20262122", "SGVs"] {
            assert!(smart_layer(inner.as_bytes()).is_some(), "{inner}");
            let layers = smart_layers(util::b64_encode(inner.as_bytes()).as_bytes());
            assert_eq!(layers, [(Op::Base64Decode, inner.as_bytes().to_vec())]);
        }
    }

    #[test]
    fn smart_layers_are_limited() {
        let mut text = "a b".to_string();
        for _ in 0..12 {
            text = text.replace('%', "%25").replace(' ', "%20");
        }
        assert_eq!(smart_layers(text.as_bytes()).len(), MAX_LAYERS);
    }

    /// The operations of the layers of `input`.
    fn smart_ops(input: &[u8]) -> Vec<Op> {
        smart_layers(input).into_iter().map(|(op, _)| op).collect()
    }

    #[test]
    fn smart_decode_reads_gzip_in_base64_hex_and_raw() {
        let gz = gzip_compress(b"user=admin&id=7").unwrap();
        let inside = b"user=admin&id=7".to_vec();
        let b64 = util::b64_encode(&gz);
        assert_eq!(
            smart_layers(b64.as_bytes()),
            [
                (Op::Base64Decode, gz.clone()),
                (Op::GzipDecode, inside.clone())
            ]
        );
        let hex = util::hex_encode(&gz);
        assert_eq!(
            smart_layers(hex.as_bytes()),
            [
                (Op::AsciiHexDecode, gz.clone()),
                (Op::GzipDecode, inside.clone())
            ]
        );
        assert_eq!(smart_layers(&gz), [(Op::GzipDecode, inside)]);
        // One layer is all the text API undoes: the gzip bytes are not text.
        assert!(apply(Op::SmartDecode, &b64).is_err());
    }

    #[test]
    fn smart_decode_reads_gzip_under_url_encoding_and_gzip_of_encoded_text() {
        let gz = gzip_compress(b"user=admin").unwrap();
        let b64 = util::b64_encode(&gz);
        // Base64 of gzip, URL-encoded once more.
        assert_eq!(
            smart_ops(url_encode(&b64).as_bytes()),
            [Op::UrlDecode, Op::Base64Decode, Op::GzipDecode]
        );
        // What the gzip holds is a layer of its own.
        let inner = gzip_compress(b"a%20b%26c").unwrap();
        assert_eq!(
            smart_layers(util::b64_encode(&inner).as_bytes()),
            [
                (Op::Base64Decode, inner),
                (Op::GzipDecode, b"a%20b%26c".to_vec()),
                (Op::UrlDecode, b"a b&c".to_vec()),
            ]
        );
    }

    #[test]
    fn smart_decode_refuses_base64_of_random_bytes() {
        // Not text, and not gzip either.
        let bytes = [0x00, 0xfe, 0x10, 0x80, 0x01, 0xff];
        assert!(smart_layers(util::b64_encode(&bytes).as_bytes()).is_empty());
    }

    /// A byte that is not text goes through the layer that is read as it is.
    #[test]
    fn smart_decode_keeps_bytes_that_are_not_text() {
        let mut bytes = vec![0xff];
        bytes.extend_from_slice(b"%41");
        assert_eq!(smart_layers(&bytes), [(Op::UrlDecode, vec![0xff, b'A'])]);
    }

    /// HTML decode reads text only: a picture in gzip is not changed by it.
    #[test]
    fn smart_decode_does_not_change_binary_data_inside_gzip() {
        let picture = b"\x89PNG\xff&lt;\xfe".to_vec();
        let gz = gzip_compress(&picture).unwrap();
        assert_eq!(smart_layers(&gz), [(Op::GzipDecode, picture)]);
    }

    #[test]
    fn smart_decode_refuses_gzip_that_is_damaged_or_cut_off() {
        let mut damaged = gzip_compress(b"payload").unwrap();
        let last = damaged.len() - 8;
        damaged[last] ^= 1;
        assert!(smart_layers(&damaged).is_empty());
        assert!(smart_layers(util::b64_encode(&damaged).as_bytes()).is_empty());
        let whole = gzip_compress(b"payload").unwrap();
        assert!(smart_layers(&whole[..whole.len() - 4]).is_empty());
    }

    #[test]
    fn smart_decode_refuses_gzip_over_the_size_limit() {
        let big = gzip_compress(&vec![0; MAX_GZIP_DECODE as usize + 1]).unwrap();
        assert!(smart_layers(&big).is_empty());
        assert!(smart_layers(util::b64_encode(&big).as_bytes()).is_empty());
    }

    #[test]
    fn pipeline_applies_ops_in_order() {
        assert_eq!(
            pipeline("Hello", &[Op::Base64Encode, Op::UrlEncode]).unwrap(),
            "%53%47%56%73%62%47%38%3d"
        );
        assert_eq!(
            pipeline("Hello", &[Op::UrlEncode, Op::Base64Encode]).unwrap(),
            "JTQ4JTY1JTZjJTZjJTZm"
        );
        assert_eq!(pipeline("Hello", &[]).unwrap(), "Hello");
        assert_eq!(
            pipeline(
                "a b",
                &[
                    Op::UrlEncode,
                    Op::Base64Encode,
                    Op::Base64Decode,
                    Op::UrlDecode
                ]
            )
            .unwrap(),
            "a b"
        );
        let err = pipeline("Hello", &[Op::Base64Encode, Op::HexDecode]).unwrap_err();
        assert!(err.starts_with("step 2 ("), "{err}");
    }
}

#[cfg(test)]
mod byte_safe_tests {
    use super::*;

    #[test]
    fn octal_preserves_mixed_utf8() {
        assert_eq!(
            apply(Op::OctalEncode, "שלום 72 café 105 🦀").unwrap(),
            "שלום 110 café 151 🦀"
        );
        assert_eq!(
            apply(Op::OctalDecode, "שלום 110 café 151 🦀").unwrap(),
            "שלום 72 café 105 🦀"
        );
    }

    #[test]
    fn binary_preserves_mixed_utf8() {
        assert_eq!(
            apply(Op::BinaryEncode, "שלום 72 café 105 🦀").unwrap(),
            "שלום 1001000 café 1101001 🦀"
        );
        assert_eq!(
            apply(Op::BinaryDecode, "שלום 1001000 café 1101001 🦀").unwrap(),
            "שלום 72 café 105 🦀"
        );
    }

    #[test]
    fn untouched_utf8_is_byte_identical_for_all_numeric_operations() {
        let text = "שלום café e\u{301} 🦀 ٧٢ １２\0\n";
        for op in [
            Op::OctalEncode,
            Op::OctalDecode,
            Op::BinaryEncode,
            Op::BinaryDecode,
        ] {
            assert_eq!(
                apply(op, text).unwrap().as_bytes(),
                text.as_bytes(),
                "{op:?}"
            );
        }
    }

    #[test]
    fn ascii_radix_compatibility() {
        for (encode, decode, encoded) in [
            (Op::OctalEncode, Op::OctalDecode, "Hi 110\\151-0 377"),
            (
                Op::BinaryEncode,
                Op::BinaryDecode,
                "Hi 1001000\\1101001-0 11111111",
            ),
        ] {
            assert_eq!(apply(encode, "Hi 72\\105-0 255").unwrap(), encoded);
            assert_eq!(apply(decode, encoded).unwrap(), "Hi 72\\105-0 255");
        }
        assert_eq!(apply(Op::OctalDecode, "1789").unwrap(), "1589");
        assert_eq!(apply(Op::BinaryDecode, "10211").unwrap(), "223");
    }

    #[test]
    fn overflowing_digit_runs_and_surrounding_utf8_are_untouched() {
        let text = format!("é{}🦀", "9".repeat(100));
        assert_eq!(apply(Op::OctalEncode, &text).unwrap(), text);
        assert_eq!(apply(Op::BinaryEncode, &text).unwrap(), text);
    }

    #[test]
    fn gzip_codec_roundtrips_empty_non_ascii_and_every_byte() {
        for bytes in [
            Vec::new(),
            "שלום café 🦀".as_bytes().to_vec(),
            (0..=255).collect(),
        ] {
            let compressed = gzip_compress(&bytes).unwrap();
            assert_eq!(gzip_decompress(&compressed).unwrap(), bytes);
        }
    }

    #[test]
    fn gzip_ui_roundtrip_uses_base64_not_lossy_binary_text() {
        for text in ["", "ASCII\0\n", "שלום café 🦀"] {
            let encoded = apply(Op::GzipEncode, text).unwrap();
            let raw = util::b64_decode(&encoded).expect("GZIP UI output must be base64");
            assert_eq!(&raw[..3], &[0x1f, 0x8b, 8]);
            assert_eq!(gzip_decompress(&raw).unwrap(), text.as_bytes());
            assert_eq!(apply(Op::GzipDecode, &encoded).unwrap(), text);
        }
    }

    #[test]
    fn gzip_decode_reads_every_member() {
        let two = [
            gzip_compress(b"one, ").unwrap(),
            gzip_compress(b"two").unwrap(),
        ]
        .concat();
        assert_eq!(gzip_decompress(&two).unwrap(), b"one, two");
        // Bytes behind the last one are no reason to show nothing.
        let padded = [&two[..], &[0; 20]].concat();
        assert_eq!(gzip_decompress(&padded).unwrap(), b"one, two");
    }

    #[test]
    fn gzip_rejects_invalid_and_truncated_input() {
        assert!(apply(Op::GzipDecode, "%%%not base64%%%").is_err());
        assert!(apply(Op::GzipDecode, &util::b64_encode(b"not gzip")).is_err());
        assert!(apply(Op::GzipDecode, "").is_err());
        let compressed = gzip_compress(b"payload").unwrap();
        assert!(gzip_decompress(&compressed[..compressed.len() - 4]).is_err());
        let mut corrupt = compressed;
        let last = corrupt.len() - 8;
        corrupt[last] ^= 1;
        assert!(gzip_decompress(&corrupt).is_err());
    }

    #[test]
    fn gzip_ui_rejects_non_utf8_instead_of_silently_replacing_bytes() {
        let encoded = util::b64_encode(&gzip_compress(&[0xff, 0xfe, 0]).unwrap());
        assert!(apply(Op::GzipDecode, &encoded).is_err());
    }
}

#[cfg(test)]
mod gzip_contract_tests {
    use super::*;

    #[test]
    fn output_limit_accepts_exact_limit_and_rejects_one_extra_byte() {
        let encoded = gzip_compress(b"12345").unwrap();
        assert_eq!(gzip_decompress_limited(&encoded, 5).unwrap(), b"12345");
        assert_eq!(
            gzip_decompress_limited(&encoded, 4).unwrap_err(),
            "gzip output too large"
        );
        assert_eq!(MAX_GZIP_DECODE, 64 * 1024 * 1024);
    }

    #[test]
    fn externally_encoded_gzip_decodes_and_non_utf8_has_an_explicit_error() {
        use base64::Engine;
        let external = base64::engine::general_purpose::STANDARD
            .encode(gzip_compress("café".as_bytes()).unwrap());
        assert_eq!(apply(Op::GzipDecode, &external).unwrap(), "café");
        let binary = util::b64_encode(&gzip_compress(&[0xff]).unwrap());
        assert_eq!(
            apply(Op::GzipDecode, &binary).unwrap_err(),
            "GZIP output is not UTF-8 text"
        );
        let legacy = String::from_utf8_lossy(&gzip_compress(b"legacy").unwrap()).into_owned();
        assert!(
            apply(Op::GzipDecode, &legacy)
                .unwrap_err()
                .starts_with("expected base64-encoded GZIP:")
        );
    }

    /// #985: the command-line names reach every operation, hash entries
    /// included, whatever the case.
    #[test]
    fn operations_are_found_by_their_command_line_names() {
        assert_eq!(parse_op("base64-decode"), Some(Op::Base64Decode));
        assert_eq!(parse_op(" SHA256 "), Some(Op::Sha256));
        assert_eq!(parse_op("Smart-Decode"), Some(Op::SmartDecode));
        for (name, op) in OP_NAMES {
            assert_eq!(parse_op(name), Some(*op), "{name}");
        }
        let Some(Op::Hash(spec)) = parse_op("hash:sha-384") else {
            panic!("hash:sha-384 is a Hash menu entry");
        };
        assert_eq!(spec.label, "SHA-384");
        assert_eq!(parse_op("hash:no-such-digest"), None);
        assert_eq!(parse_op("nonsense"), None);
        assert_eq!(
            parse_op("url"),
            None,
            "an encode/decode direction is required"
        );
        assert_eq!(parse_op(""), None);
    }
}
