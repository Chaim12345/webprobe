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
pub const PLAINTEXT_PASSWORD_ISSUE: &str = "Password stored in plaintext";

/// The cost of each bcrypt hash in `text` (`$2a$`, `$2b$`, `$2x$` or
/// `$2y$`, two cost digits, then 53 characters of bcrypt's base64).
pub fn bcrypt_costs(text: &str) -> Vec<u32> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(at) = text[i..].find("$2").map(|k| k + i) {
        i = at + 2;
        let Some(h) = b.get(at..at + 60) else { break };
        let alphabet = |c: &u8| c.is_ascii_alphanumeric() || *c == b'.' || *c == b'/';
        if matches!(h[2], b'a' | b'b' | b'x' | b'y')
            && h[3] == b'$'
            && h[4].is_ascii_digit()
            && h[5].is_ascii_digit()
            && h[6] == b'$'
            && h[7..].iter().all(alphabet)
            && !b.get(at + 60).is_some_and(alphabet)
        {
            out.push(u32::from(h[4] - b'0') * 10 + u32::from(h[5] - b'0'));
        }
    }
    out
}

/// Lowest bcrypt cost not reported (OWASP's minimum is 10).
const BCRYPT_MIN_COST: u32 = 10;

/// What a response to a working login says about how the password is
/// stored, given the password sent (`password`), the answer to it
/// (`answer`) and the answer to a wrong password (`wrong`, sent as
/// `wrong_value`). Something only the working login shows: an unsalted
/// fast digest of the password, a bcrypt hash of low cost, or the password
/// itself when a wrong password is not echoed (a page that echoes every
/// input is not storing it). (issue, confidence, detail).
pub fn stored_password_verdict(
    password: &str,
    answer: &str,
    wrong_value: &str,
    wrong: &str,
) -> Option<(&'static str, &'static str, String)> {
    if password.chars().count() < 6 || answer == wrong {
        return None;
    }
    if let Some(alg) = digest_in(answer, password)
        && digest_in(wrong, password).is_none()
    {
        return Some((
            PASSWORD_HASH_ISSUE,
            "Firm",
            format!(
                "the response to a working login holds the unsalted {alg} digest of the password that was sent. A fast, unsalted hash lets a stolen hash be cracked quickly; use a slow, salted password hash (bcrypt, scrypt, Argon2)."
            ),
        ));
    }
    let wrong_costs = bcrypt_costs(wrong);
    if let Some(cost) = bcrypt_costs(answer)
        .into_iter()
        .filter(|c| *c < BCRYPT_MIN_COST && !wrong_costs.contains(c))
        .min()
    {
        return Some((
            PASSWORD_HASH_ISSUE,
            "Tentative",
            format!(
                "the response to a working login holds a bcrypt hash of cost {cost}, below the minimum of {BCRYPT_MIN_COST}; the answer to a wrong password does not. A low cost lets a stolen hash be cracked quickly."
            ),
        ));
    }
    // As sent, HTML-escaped, or JSON-escaped the way Go and others write
    // it (`&`, `<` and `>` as \u escapes).
    let shown = |text: &str, value: &str| {
        let json = value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('&', "\\u0026")
            .replace('<', "\\u003c")
            .replace('>', "\\u003e");
        text.contains(value) || text.contains(&util::html_encode(value)) || text.contains(&json)
    };
    if shown(answer, password) && !shown(wrong, password) && !shown(wrong, wrong_value) {
        return Some((
            PLAINTEXT_PASSWORD_ISSUE,
            "Tentative",
            "the response to a working login shows the password that was sent, while a wrong password is not echoed back: the application appears to keep the password in a recoverable form and return it. Store only a slow, salted hash.".to_string(),
        ));
    }
    None
}
pub const ECB_ISSUE: &str = "Block cipher in ECB mode applied to input";

/// The insertion points whose value an application might hash or encrypt.
fn value_point(ip: &InsertionPoint) -> bool {
    match &ip.kind {
        IpKind::Query
        | IpKind::Body
        | IpKind::Json(_)
        | IpKind::GraphqlArg { .. }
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
        | IpKind::Base64 { .. }
        | IpKind::Extension(_) => false,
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
    let blocks: Vec<&[u8; 16]> = bytes.as_chunks::<16>().0.iter().collect();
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
        // A working login's answer (the baseline: the captured password is
        // presumably right) against a wrong password's.
        if password_like(&ip.name)
            && (cx.runs(PASSWORD_HASH_ISSUE) || cx.runs(PLAINTEXT_PASSWORD_ISSUE))
        {
            let wrong_value = format!("Wp{}9", util::rnd_id(10));
            if let Some(wrong) = send(&wrong_value)
                && let Some((issue, confidence, detail)) = stored_password_verdict(
                    &ip.decoded_value(),
                    &cx.baseline.body,
                    &wrong_value,
                    &wrong,
                )
                && cx.runs(issue)
            {
                let original = ScanEvidence::new(cx.req.as_bytes(), cx.baseline.resp.as_deref());
                cx.report(vec![
                    mk_point(issue, "medium", confidence, &cx.entry, ip, detail).with_evidence(
                        std::iter::once(original)
                            .chain(rec.last(&wrong_value))
                            .collect(),
                    ),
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

pub const DESER_ISSUE: &str = "Insecure deserialization";

/// The serialization formats a parameter value can be recognised as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SerialFormat {
    /// A Java object stream, base64 (`rO0AB...`).
    JavaB64,
    /// PHP `serialize()` text.
    Php,
    /// A Python pickle, base64, protocol 2 to 5.
    PickleB64,
}

impl SerialFormat {
    fn name(self) -> &'static str {
        match self {
            SerialFormat::JavaB64 => "Java serialized object",
            SerialFormat::Php => "PHP serialized object",
            SerialFormat::PickleB64 => "Python pickle",
        }
    }
    /// Error texts the format's deserializer writes.
    fn signatures(self) -> &'static [&'static str] {
        match self {
            SerialFormat::JavaB64 => &[
                "ClassNotFoundException",
                "InvalidClassException",
                "StreamCorruptedException",
                "java.io.ObjectInputStream",
            ],
            SerialFormat::Php => &["__PHP_Incomplete_Class", "unserialize()", "Error at offset"],
            SerialFormat::PickleB64 => &[
                "UnpicklingError",
                "_pickle.",
                "pickle.loads",
                "No module named",
            ],
        }
    }
    /// A value of this format naming a class or module that cannot exist.
    fn probe(self, tag: &str) -> String {
        match self {
            SerialFormat::JavaB64 => {
                let cls = format!("wp.Probe{tag}");
                let mut b = vec![0xAC, 0xED, 0x00, 0x05, 0x73, 0x72, 0, cls.len() as u8];
                b.extend_from_slice(cls.as_bytes());
                b.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1, 0x02, 0x00, 0x00, 0x78, 0x70]);
                util::b64_encode(&b)
            }
            SerialFormat::Php => {
                let cls = format!("WpProbe{tag}");
                format!("O:{}:\"{cls}\":0:{{}}", cls.len())
            }
            SerialFormat::PickleB64 => {
                let mut b = vec![0x80, 0x04, b'c'];
                b.extend_from_slice(format!("wp{tag}\nX\n.").as_bytes());
                util::b64_encode(&b)
            }
        }
    }
}

/// The serialization format `value` is in, if any.
pub fn serial_format(value: &str) -> Option<SerialFormat> {
    let v = util::url_decode(value.trim());
    let php = v.len() > 4
        && matches!(v.as_bytes()[0], b'O' | b'a' | b'C')
        && v.as_bytes()[1] == b':'
        && v[2..].starts_with(|c: char| c.is_ascii_digit());
    if php {
        return Some(SerialFormat::Php);
    }
    let raw = util::b64_decode(&v).ok()?;
    if raw.starts_with(&[0xAC, 0xED, 0x00, 0x05]) {
        return Some(SerialFormat::JavaB64);
    }
    if raw.len() > 2 && raw[0] == 0x80 && (2..=5).contains(&raw[1]) {
        return Some(SerialFormat::PickleB64);
    }
    None
}

/// Insecure deserialization (WebProbe extra): a parameter whose value is a
/// serialized object is sent one naming a class that cannot exist; the
/// deserializer's error, absent from the base response, shows the value
/// is deserialized. A server that treats the value as an opaque token
/// (and echoes it) writes no such error.
pub struct DeserializationProbe;

impl PointCheck for DeserializationProbe {
    fn id(&self) -> &'static str {
        "active.insecure-deserialization"
    }
    fn issue(&self) -> &'static str {
        DESER_ISSUE
    }
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        value_point(ip)
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        let ip = pt.ip;
        if cx.stopped() || !cx.runs(self.issue()) {
            return;
        }
        let Some(format) = serial_format(&ip.value) else {
            if ip.kind == IpKind::Cookie {
                json_state_probe(cx, ip);
            }
            return;
        };
        let sigs = format.signatures();
        if sigs.iter().any(|s| cx.baseline.body.contains(s)) {
            return;
        }
        let probe = format.probe(&util::rnd_id(6));
        let value = if matches!(ip.kind, IpKind::Query | IpKind::Body) {
            util::encode_url_param(&probe)
        } else {
            probe.clone()
        };
        let req = inject_payload(&cx.req, ip, &value);
        let Some(resp) = cx.send(req.as_bytes()) else {
            return;
        };
        let text = String::from_utf8_lossy(&resp);
        if let Some(sig) = sigs.iter().find(|s| text.contains(**s)) {
            cx.report(vec![
                mk_point(
                    DESER_ISSUE,
                    "high",
                    "Firm",
                    &cx.entry,
                    ip,
                    format!(
                        "the value is a {}. A value naming a class that cannot exist drew the deserializer's error <b>{}</b>, which the base response does not have: the application deserializes data the client controls.",
                        format.name(),
                        util::html_encode(sig)
                    ),
                )
                .with_evidence(vec![ScanEvidence::new(req.as_bytes(), Some(&resp))]),
            ]);
        }
        cx.progress();
    }
}

/// The body of `resp` with every echo of `sent` removed, so two answers
/// that differ only by echoing what was sent compare equal.
fn answer(resp: &[u8], sent: &[&str]) -> (String, String) {
    let p = util::parse_http(resp);
    let mut body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).into_owned();
    for s in sent.iter().filter(|s| s.len() > 2) {
        body = body.replace(*s, "");
    }
    (p.status, body)
}

/// A cookie holding client-side state as base64 JSON. Two probes:
/// a polymorphic binder builds the class `@class` names, so a class the
/// runtime has answers differently from one it cannot have, and names it;
/// an unsigned binder accepts `{}` with an answer of its own while broken
/// JSON gets the same answer as the original value. A signed or opaque
/// cookie answers all of these alike.
fn json_state_probe(cx: &ScanCtx, ip: &InsertionPoint) {
    let send = |doc: &str| -> Option<(String, Vec<u8>, (String, String))> {
        let v = util::b64_encode(doc.as_bytes());
        let req = inject_payload(&cx.req, ip, &v);
        let resp = cx.send(req.as_bytes())?;
        let a = answer(&resp, &[&v, &ip.value]);
        Some((req, resp, a))
    };
    let tag = util::rnd_id(6);
    let known = "java.util.HashMap";
    let unknown = format!("wp.Probe{tag}");
    let Some((kreq, kresp, ka)) = send(&format!("{{\"@class\":\"{known}\"}}")) else {
        return;
    };
    let Some((_, _, ua)) = send(&format!("{{\"@class\":\"{unknown}\"}}")) else {
        return;
    };
    let Some(bresp) = cx.baseline.resp.as_deref() else {
        return;
    };
    let base = answer(bresp, &[&ip.value]);
    if ka != ua && ka.1.contains(known) && !base.1.contains(known) && !ua.1.contains(known) {
        cx.report(vec![
            mk_point(
                DESER_ISSUE,
                "high",
                "Firm",
                &cx.entry,
                ip,
                format!(
                    "the cookie is read as base64 JSON and the class its <b>@class</b> member names is built: <b>{known}</b> was named back in the answer, while a class that cannot exist was refused. The application builds objects of a type the client chooses."
                ),
            )
            .with_evidence(vec![ScanEvidence::new(kreq.as_bytes(), Some(&kresp))]),
        ]);
        return;
    }
    let Some((oreq, oresp, oa)) = send("{}") else {
        return;
    };
    let Some((_, _, ba)) = send(&format!("{{\"wp{tag}")) else {
        return;
    };
    if oa != base && ba == base && oa.0.starts_with('2') && oa != ua {
        cx.report(vec![
            mk_point(
                DESER_ISSUE,
                "low",
                "Tentative",
                &cx.entry,
                ip,
                "the cookie is read as unsigned base64 JSON: an empty object drew an answer of its own, while broken JSON was answered like the original value. Client-held state that is deserialized without a signature can be changed by the client.".to_string(),
            )
            .with_evidence(vec![ScanEvidence::new(oreq.as_bytes(), Some(&oresp))]),
        ]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_that_differ_only_by_an_echo_compare_equal() {
        let r = |b: &str| {
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{b}", b.len()).into_bytes()
        };
        assert_eq!(
            answer(&r("unknown token: e30="), &["e30="]),
            answer(&r("unknown token: eyJ3cCI6MX0="), &["eyJ3cCI6MX0="])
        );
        assert_ne!(
            answer(&r("Theme: null"), &["e30="]),
            answer(&r("Deserialization failed"), &["e30="])
        );
    }

    #[test]
    fn serialized_values_are_recognised() {
        assert_eq!(
            serial_format("rO0ABXNyABNjb20uZXhhbXBsZS5Qcm9maWxlAAAAAAAAAAECAAB4cA=="),
            Some(SerialFormat::JavaB64)
        );
        assert_eq!(
            serial_format("O%3A4%3A%22Cart%22%3A1%3A%7Bs%3A5%3A%22items%22%3Bi%3A3%3B%7D"),
            Some(SerialFormat::Php)
        );
        assert_eq!(serial_format("gARLBS4="), Some(SerialFormat::PickleB64));
        assert_eq!(serial_format("seed"), None);
        assert_eq!(serial_format("e30="), None);
        for f in [
            SerialFormat::JavaB64,
            SerialFormat::Php,
            SerialFormat::PickleB64,
        ] {
            assert_eq!(serial_format(&f.probe("x1")), Some(f), "{f:?}");
        }
    }

    #[test]
    fn stored_password_verdicts() {
        use super::{PASSWORD_HASH_ISSUE, PLAINTEXT_PASSWORD_ISSUE, stored_password_verdict};
        let pw = "Correct-Horse-9";
        let sha1 = {
            let spec = hash_list::by_label("SHA-1").unwrap();
            hash_list::digest(spec, pw.as_bytes())
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let fail = "<p>Invalid credentials</p>";
        let issue = |answer: &str, wrong: &str| {
            stored_password_verdict(pw, answer, "Wpxyz9", wrong).map(|v| (v.0, v.1))
        };
        assert_eq!(
            issue(&format!("{{\"hash\":\"{sha1}\"}}"), fail),
            Some((PASSWORD_HASH_ISSUE, "Firm"))
        );
        let cost = |c: &str| {
            format!(
                "{{\"hash\":\"$2b${c}$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ01234\"}}"
            )
        };
        assert_eq!(
            issue(&cost("04"), fail),
            Some((PASSWORD_HASH_ISSUE, "Tentative"))
        );
        assert_eq!(issue(&cost("12"), fail), None, "cost 12 is fine");
        assert_eq!(
            issue("<p>password: Correct-Horse-9</p>", fail),
            Some((PLAINTEXT_PASSWORD_ISSUE, "Tentative"))
        );
        assert_eq!(
            stored_password_verdict(
                "Tr0ub4dor&3x",
                r#"{"passwordInDB":"Tr0ub4dor\u00263x"}"#,
                "Wpxyz9",
                fail
            )
            .map(|v| v.0),
            Some(PLAINTEXT_PASSWORD_ISSUE),
            "JSON-escaped"
        );
        // An echo of every input stores nothing.
        assert_eq!(
            issue("<p>you sent Correct-Horse-9</p>", "<p>you sent Wpxyz9</p>"),
            None
        );
        // The same answer either way says nothing about the login.
        assert_eq!(issue(fail, fail), None);
        assert_eq!(
            stored_password_verdict("abc", "abc", "Wpxyz9", fail),
            None,
            "too short to tell"
        );
        assert_eq!(
            super::bcrypt_costs("x$2y$07$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ01234\""),
            vec![7]
        );
        assert!(super::bcrypt_costs("$2y$07$short").is_empty());
    }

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
