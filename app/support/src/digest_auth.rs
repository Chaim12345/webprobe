//! HTTP Digest access authentication (RFC 7616, and RFC 2617's form
//! without `qop`): reading a `WWW-Authenticate: Digest` challenge and
//! computing the `Authorization` value that answers it. MD5, MD5-sess,
//! SHA-256 and SHA-256-sess, with `qop=auth` or none.

use md5::Digest as _;

/// A Digest challenge, as the server sent it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Challenge {
    pub realm: String,
    pub nonce: String,
    pub opaque: Option<String>,
    /// `MD5` when the server names none.
    pub algorithm: String,
    /// Whether the server offers `qop=auth`.
    pub qop_auth: bool,
    /// The server says the nonce it was sent is stale (not the password).
    pub stale: bool,
}

/// The parameters of a challenge or credentials value: `k=v, k="v"`.
fn params(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = text.trim();
    while !rest.is_empty() {
        let Some(eq) = rest.find('=') else { break };
        let key = rest[..eq]
            .trim()
            .trim_start_matches(',')
            .trim()
            .to_ascii_lowercase();
        rest = rest[eq + 1..].trim_start();
        let value;
        if let Some(quoted) = rest.strip_prefix('"') {
            let mut v = String::new();
            let mut chars = quoted.char_indices();
            let mut end = quoted.len();
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => {
                        if let Some((_, next)) = chars.next() {
                            v.push(next);
                        }
                    }
                    '"' => {
                        end = i + 1;
                        break;
                    }
                    c => v.push(c),
                }
            }
            value = v;
            rest = quoted.get(end..).unwrap_or("");
        } else {
            let end = rest.find(',').unwrap_or(rest.len());
            value = rest[..end].trim().to_string();
            rest = &rest[end..];
        }
        out.push((key, value));
        rest = rest.trim_start().trim_start_matches(',').trim_start();
    }
    out
}

impl Challenge {
    /// Read the value of a `WWW-Authenticate` header; None unless it is a
    /// Digest challenge with a nonce and an algorithm this module computes.
    pub fn parse(header_value: &str) -> Option<Self> {
        let value = header_value.trim();
        if !value.get(..6)?.eq_ignore_ascii_case("digest") {
            return None;
        }
        let mut c = Challenge {
            algorithm: "MD5".to_string(),
            ..Default::default()
        };
        let mut nonce = false;
        let mut qop_offered = false;
        // A control character in a value would end up in the request's
        // Authorization line.
        if value.chars().any(|c| c.is_control()) {
            return None;
        }
        for (k, v) in params(&value[6..]) {
            match k.as_str() {
                "realm" => c.realm = v,
                "nonce" => {
                    c.nonce = v;
                    nonce = true;
                }
                "opaque" => c.opaque = Some(v),
                "algorithm" => c.algorithm = v,
                "qop" => {
                    qop_offered = true;
                    c.qop_auth = v.split(',').any(|q| q.trim().eq_ignore_ascii_case("auth"));
                }
                "stale" => c.stale = v.eq_ignore_ascii_case("true"),
                _ => {}
            }
        }
        let known = ["md5", "md5-sess", "sha-256", "sha-256-sess"]
            .contains(&c.algorithm.to_ascii_lowercase().as_str());
        // A server that offers only `auth-int` cannot be answered here.
        (nonce && known && (c.qop_auth || !qop_offered)).then_some(c)
    }

    fn hash(&self, data: &str) -> String {
        let bytes: Vec<u8> = if self.algorithm.to_ascii_lowercase().starts_with("sha-256") {
            sha2::Sha256::digest(data.as_bytes()).to_vec()
        } else {
            md5::Md5::digest(data.as_bytes()).to_vec()
        };
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The `Authorization` value for one request. `nc` counts the requests
    /// answered with this nonce, from 1; `cnonce` is the client's own
    /// random value (used with `qop` and the `-sess` algorithms).
    pub fn authorization(
        &self,
        username: &str,
        password: &str,
        method: &str,
        uri: &str,
        nc: u32,
        cnonce: &str,
    ) -> String {
        let mut ha1 = self.hash(&format!("{username}:{}:{password}", self.realm));
        if self.algorithm.to_ascii_lowercase().ends_with("-sess") {
            ha1 = self.hash(&format!("{ha1}:{}:{cnonce}", self.nonce));
        }
        let ha2 = self.hash(&format!("{method}:{uri}"));
        let quote = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let mut out = format!(
            "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", algorithm={}",
            quote(username),
            quote(&self.realm),
            quote(&self.nonce),
            quote(uri),
            self.algorithm
        );
        let response = if self.qop_auth {
            let nc = format!("{nc:08x}");
            out.push_str(&format!(
                ", qop=auth, nc={nc}, cnonce=\"{}\"",
                quote(cnonce)
            ));
            self.hash(&format!("{ha1}:{}:{nc}:{cnonce}:auth:{ha2}", self.nonce))
        } else {
            self.hash(&format!("{ha1}:{}:{ha2}", self.nonce))
        };
        out.push_str(&format!(", response=\"{response}\""));
        if let Some(opaque) = &self.opaque {
            out.push_str(&format!(", opaque=\"{}\"", quote(opaque)));
        }
        out
    }
}

/// Where the challenge of `scheme` starts in a `WWW-Authenticate` value:
/// at its start, or after a comma when one line carries several. Text
/// inside a quoted string is not a challenge.
pub fn challenge_at(value: &str, scheme: &str) -> Option<usize> {
    let lower = value.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let (mut quoted, mut escaped, mut boundary) = (false, false, true);
    for (i, b) in bytes.iter().enumerate() {
        if quoted {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => quoted = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => quoted = true,
            b',' => boundary = true,
            b if b.is_ascii_whitespace() => {}
            _ => {
                if boundary
                    && lower[i..].starts_with(scheme)
                    && bytes
                        .get(i + scheme.len())
                        .is_none_or(|c| c.is_ascii_whitespace() || *c == b',')
                {
                    return Some(i);
                }
                boundary = false;
            }
        }
    }
    None
}

/// Whether an `Authorization: Digest ...` value answers `challenge` for
/// this user, password, method and request target: what a server checks.
pub fn verifies(
    authorization: &str,
    challenge: &Challenge,
    username: &str,
    password: &str,
    method: &str,
) -> bool {
    let Some(rest) = authorization.trim().get(6..) else {
        return false;
    };
    let p = params(rest);
    let get = |k: &str| p.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
    let (Some(uri), Some(response)) = (get("uri"), get("response")) else {
        return false;
    };
    let nc = get("nc")
        .and_then(|n| u32::from_str_radix(n, 16).ok())
        .unwrap_or(0);
    let expected = challenge.authorization(
        username,
        password,
        method,
        uri,
        nc,
        get("cnonce").unwrap_or(""),
    );
    get("username") == Some(username)
        && get("nonce") == Some(challenge.nonce.as_str())
        && params(&expected[6..])
            .iter()
            .any(|(k, v)| k == "response" && v == response)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 2617 section 3.5 (MD5, qop=auth) and RFC 7616 section 3.9.1
    /// (SHA-256): the documents' own worked examples.
    #[test]
    fn the_rfc_examples_compute() {
        let c = Challenge::parse(
            "Digest realm=\"testrealm@host.com\", qop=\"auth,auth-int\", \
             nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"",
        )
        .unwrap();
        assert!(c.qop_auth && !c.stale && c.algorithm == "MD5");
        let a = c.authorization(
            "Mufasa",
            "Circle Of Life",
            "GET",
            "/dir/index.html",
            1,
            "0a4f113b",
        );
        assert!(
            a.contains("response=\"6629fae49393a05397450978507c4ef1\""),
            "{a}"
        );
        assert!(
            a.contains("nc=00000001") && a.contains("opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"")
        );
        assert!(verifies(&a, &c, "Mufasa", "Circle Of Life", "GET"));
        assert!(!verifies(&a, &c, "Mufasa", "wrong", "GET"));

        let c = Challenge::parse(
            "Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", algorithm=SHA-256, \
             nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", \
             opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"",
        )
        .unwrap();
        let a = c.authorization(
            "Mufasa",
            "Circle of Life",
            "GET",
            "/dir/index.html",
            1,
            "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
        );
        assert!(
            a.contains(
                "response=\"753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1\""
            ),
            "{a}"
        );
    }

    #[test]
    fn a_challenge_without_qop_and_other_schemes() {
        // RFC 2069 form: no qop, so no nc or cnonce in the answer.
        let c = Challenge::parse("digest realm=\"r\", nonce=abc, stale=TRUE").unwrap();
        assert!(c.stale && !c.qop_auth);
        let a = c.authorization("u", "p", "GET", "/", 1, "x");
        assert!(!a.contains("qop=") && !a.contains("cnonce"));
        assert!(verifies(&a, &c, "u", "p", "GET"));
        assert!(Challenge::parse("Basic realm=\"r\"").is_none());
        assert!(Challenge::parse("Digest realm=\"r\"").is_none(), "no nonce");
        assert!(Challenge::parse("Digest nonce=\"n\", algorithm=SHA-512-256").is_none());
    }
}
