//! WebProbe extra checks for weak cryptography applied to the value sent
//! at an insertion point. Burp has no such issue types, so these run and
//! report only with "WebProbe extra checks" on.
//!
//! - A fresh random value is sent; its MD5, SHA-1 or NTLM (MD4 of
//!   UTF-16LE) digest in the response is "Weak hash algorithm applied to
//!   input". For a password-like parameter, any fast unsalted digest
//!   (those three, SHA-256 or SHA-512) is "Password hash with insufficient
//!   computational effort". A digest printed on every page is not the
//!   digest of a value made up for this request, so it does not count.
//! - A value of 48 identical bytes is sent; a base64 or hex token in the
//!   response whose 16-byte blocks repeat, when the token for 48 random
//!   bytes does not repeat and does not hold the plaintext, is "Block
//!   cipher in ECB mode applied to input".

use super::*;
use webprobe_support::hash_list;

pub const WEAK_HASH_ISSUE: &str = "Weak hash algorithm applied to input";
pub const PASSWORD_HASH_ISSUE: &str = "Password hash with insufficient computational effort";
pub const ECB_ISSUE: &str = "Block cipher in ECB mode applied to input";

/// The insertion points whose value an application might hash or encrypt.
fn value_point(ip: &InsertionPoint) -> bool {
    match &ip.kind {
        IpKind::Query
        | IpKind::Body
        | IpKind::Json(_)
        | IpKind::Multipart { .. }
        | IpKind::Cookie
        | IpKind::XmlParam { .. }
        | IpKind::XmlTag { .. } => true,
        IpKind::MultipartFilename { .. }
        | IpKind::Header
        | IpKind::PathFolder(_)
        | IpKind::PathFilename(_)
        | IpKind::EntireBody
        | IpKind::XmlAttr { .. }
        | IpKind::ParamName(_)
        | IpKind::Base64 { .. } => false,
    }
}

/// A parameter that carries a password.
pub fn password_like(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("pass") || n.contains("pwd") || n == "pw"
}

/// Which digest of `value` the response text holds, if any: hex in either
/// case or standard base64. The strongest algorithm is tried first.
pub fn digest_in(text: &str, value: &str) -> Option<&'static str> {
    let utf16: Vec<u8> = value.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let tries: [(&str, &str, &[u8]); 5] = [
        ("SHA-512", "SHA-512", value.as_bytes()),
        ("SHA-256", "SHA-256", value.as_bytes()),
        ("SHA-1", "SHA-1", value.as_bytes()),
        ("MD5", "MD5", value.as_bytes()),
        ("NTLM", "MD4", &utf16),
    ];
    for (name, label, data) in tries {
        let Some(spec) = hash_list::by_label(label) else {
            continue;
        };
        let Ok(d) = hash_list::digest(spec, data) else {
            continue;
        };
        let hex: String = d.iter().map(|b| format!("{b:02x}")).collect();
        if text.contains(&hex)
            || text.contains(&hex.to_ascii_uppercase())
            || text.contains(&util::b64_encode(&d))
        {
            return Some(name);
        }
    }
    None
}

/// The tokens of a response that decode, as base64 or hex, to at least
/// three 16-byte blocks.
fn decoded_tokens(text: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let is_tok = |c: char| c.is_ascii_alphanumeric() || "+/=_-".contains(c);
    for tok in text.split(|c: char| !is_tok(c)).filter(|t| t.len() >= 32) {
        let hex = tok.len() % 2 == 0 && tok.chars().all(|c| c.is_ascii_hexdigit());
        let bytes = if hex {
            (0..tok.len())
                .step_by(2)
                .filter_map(|i| u8::from_str_radix(&tok[i..i + 2], 16).ok())
                .collect()
        } else {
            let std = tok.replace('-', "+").replace('_', "/");
            let padded = format!("{std}{}", "=".repeat((4 - std.len() % 4) % 4));
            match util::b64_decode(&padded) {
                Ok(b) => b,
                Err(_) => continue,
            }
        };
        if bytes.len() >= 48 {
            out.push(bytes);
        }
    }
    out
}

/// Whether `bytes` has two identical 16-byte blocks.
fn repeats(bytes: &[u8]) -> bool {
    let blocks: Vec<&[u8]> = bytes.chunks_exact(16).collect();
    blocks
        .iter()
        .enumerate()
        .any(|(i, a)| blocks[i + 1..].contains(a))
}

/// ECB: the token for a periodic plaintext repeats its blocks, the token
/// for random plaintext does not, and the token is not the plaintext
/// itself encoded (base64 of "AAAA..." repeats too).
pub fn ecb_evidence(periodic_resp: &str, random_resp: &str, periodic_value: &str) -> bool {
    let random_repeats = decoded_tokens(random_resp).iter().any(|t| repeats(t));
    !random_repeats
        && decoded_tokens(periodic_resp).iter().any(|t| {
            repeats(t)
                && !t
                    .windows(periodic_value.len())
                    .any(|w| w == periodic_value.as_bytes())
        })
}

/// Weak hashing and ECB encryption of the value sent (WebProbe extra).
pub struct WeakCryptoOfInput;

impl PointCheck for WeakCryptoOfInput {
    fn id(&self) -> &'static str {
        "active.weak-crypto-of-input"
    }
    fn issue(&self) -> &'static str {
        WEAK_HASH_ISSUE
    }
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        value_point(ip)
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        let ip = pt.ip;
        let hash_issue = if password_like(&ip.name) {
            PASSWORD_HASH_ISSUE
        } else {
            WEAK_HASH_ISSUE
        };
        let rec = Recorder::default();
        let send = |value: &str| -> Option<String> {
            if cx.stopped() {
                return None;
            }
            let req = inject_payload(&cx.req, ip, value);
            let resp = rec.send(cx, value, req.as_bytes())?;
            Some(String::from_utf8_lossy(&resp).into_owned())
        };
        if cx.runs(hash_issue) {
            let value = format!("wp{}", util::rnd_id(12));
            if let Some(resp) = send(&value)
                && let Some(alg) = digest_in(&resp, &value)
                && (hash_issue == PASSWORD_HASH_ISSUE || !alg.starts_with("SHA-"))
            {
                let detail = if hash_issue == PASSWORD_HASH_ISSUE {
                    format!(
                        "the response holds the unsalted {alg} digest of the password {value:?} that was sent. A fast, unsalted hash lets a stolen hash be cracked quickly; use a slow, salted password hash (bcrypt, scrypt, Argon2)."
                    )
                } else {
                    format!(
                        "the response holds the {alg} digest of the value {value:?} that was sent. {alg} is broken for collision resistance and fast to brute-force."
                    )
                };
                cx.report(vec![
                    mk_point(hash_issue, "low", "Firm", &cx.entry, ip, detail)
                        .with_evidence(evidence([rec.last(&value)])),
                ]);
            }
        }
        if cx.runs(ECB_ISSUE) {
            let periodic = "A".repeat(48);
            let random = util::rnd_id(48);
            if let (Some(p), Some(r)) = (send(&periodic), send(&random))
                && ecb_evidence(&p, &r, &periodic)
            {
                cx.report(vec![
                    mk_point(
                        ECB_ISSUE,
                        "medium",
                        "Firm",
                        &cx.entry,
                        ip,
                        "48 identical bytes came back as a token whose 16-byte blocks repeat, while 48 random bytes did not: the value is encrypted block by block (ECB), which leaks which blocks of the plaintext are equal.",
                    )
                    .with_evidence(evidence([rec.last(&periodic), rec.last(&random)])),
                ]);
            }
        }
        cx.progress();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_of_the_value_sent_are_named() {
        // BurpSy: MD5 in JSON, NTLM in upper-case hex, SHA-256 of a password.
        assert_eq!(
            digest_in(
                r#"{"content":"checksum 8d9bf85c320375a5b8b2f9c2cc679512"}"#,
                "report-2024"
            ),
            Some("MD5")
        );
        assert_eq!(
            digest_in("<code>CA772D0F2A962C5AD88CAAB3A3B86D38</code>", "device-7"),
            Some("NTLM")
        );
        assert_eq!(
            digest_in(
                "hashed to: 1c8bfe8f801d79745c4631d09fff36c82aa37fc4cce4fc946683d7b336b63032",
                "letmein"
            ),
            Some("SHA-256")
        );
        assert_eq!(digest_in("nothing here", "letmein"), None);
        assert!(password_like("password") && password_like("new_pwd") && !password_like("token"));
    }

    #[test]
    fn ecb_needs_repeats_for_periodic_input_only_and_not_an_encoding() {
        // A stand-in block cipher: each 16-byte block maps to its MD5, so
        // equal blocks give equal ciphertext, as ECB does.
        let md5 = hash_list::by_label("MD5").expect("MD5");
        let ecb = |pt: &str| {
            let mut data = pt.as_bytes().to_vec();
            let pad = 16 - data.len() % 16;
            data.extend(std::iter::repeat_n(pad as u8, pad));
            let ct: Vec<u8> = data
                .chunks(16)
                .flat_map(|b| hash_list::digest(md5, b).expect("digest"))
                .collect();
            format!(r#"{{"content":"Sealed: {}"}}"#, util::b64_encode(&ct))
        };
        let periodic = "A".repeat(48);
        assert!(ecb_evidence(
            &ecb(&periodic),
            &ecb(&util::rnd_id(48)),
            &periodic
        ));
        // base64 of the plaintext repeats too, but holds the plaintext.
        let enc = |pt: &str| format!("Encoded: {}", util::b64_encode(pt.as_bytes()));
        assert!(!ecb_evidence(
            &enc(&periodic),
            &enc(&util::rnd_id(48)),
            &periodic
        ));
        // A token that repeats whatever is sent.
        let id = util::b64_encode(&[7u8; 16].repeat(3));
        let fixed = format!("Receipt {id}");
        assert!(!ecb_evidence(&fixed, &fixed, &periodic));
    }
}
