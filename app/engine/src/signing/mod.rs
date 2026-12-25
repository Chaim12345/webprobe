//! #2025: request signing. One place for the schemes that put a signature
//! over the request into the request: AWS Signature Version 4, OAuth 1.0a,
//! Hawk and Akamai EdgeGrid. The API client's auth kinds and the session
//! rule action "sign request" both come here.
//!
//! A signature is a pure function of the request, the scheme's settings,
//! where the request goes and what is [`Fresh`] for it (the time and a
//! nonce), so each scheme is checked against the vectors its specification
//! or vendor publishes. A signature that is already in the request is
//! replaced.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use webprobe_support::{jwt, util};

mod aws;
mod edgegrid;
mod hawk;
mod oauth1;

pub use aws::{AwsSigV4, aws_sign};
pub use edgegrid::EdgeGrid;
pub use hawk::Hawk;
pub use oauth1::{OAUTH1_METHODS, OAuth1};

/// Why a request could not be signed. Never holds a secret.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SignError(pub String);

/// What must be new for each request that is signed.
#[derive(Clone, Debug)]
pub struct Fresh {
    pub now: OffsetDateTime,
    /// Random, in the form of a UUID: every scheme here takes that form.
    pub nonce: String,
}

impl Fresh {
    /// The time now and a nonce nobody has seen.
    pub fn new() -> Fresh {
        let b: [u8; 16] = rand::random();
        let hex = util::hex_encode(&b);
        Fresh {
            now: OffsetDateTime::now_utc(),
            nonce: format!(
                "{}-{}-{}-{}-{}",
                &hex[..8],
                &hex[8..12],
                &hex[12..16],
                &hex[16..20],
                &hex[20..]
            ),
        }
    }
}

impl Default for Fresh {
    fn default() -> Fresh {
        Fresh::new()
    }
}

/// Where a request goes. The schemes that sign the server's address take
/// the request's Host header, as the server does, and this when it has
/// none.
#[derive(Clone, Copy, Debug)]
pub struct Target<'a> {
    pub host: &'a str,
    pub port: u16,
    pub https: bool,
}

/// A signing scheme with its settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scheme")]
pub enum Signing {
    #[serde(rename = "aws_sigv4")]
    AwsSigV4(AwsSigV4),
    #[serde(rename = "oauth1")]
    OAuth1(OAuth1),
    #[serde(rename = "hawk")]
    Hawk(Hawk),
    #[serde(rename = "edgegrid")]
    EdgeGrid(EdgeGrid),
}

impl Signing {
    /// The schemes' names in files and tool arguments, in display order.
    pub const KEYS: [&'static str; 4] = ["aws_sigv4", "oauth1", "hawk", "edgegrid"];

    /// The scheme `key` names, with its default settings.
    pub fn of_key(key: &str) -> Option<Signing> {
        Some(match key {
            "aws_sigv4" => Signing::AwsSigV4(AwsSigV4::default()),
            "oauth1" => Signing::OAuth1(OAuth1::default()),
            "hawk" => Signing::Hawk(Hawk::default()),
            "edgegrid" => Signing::EdgeGrid(EdgeGrid::default()),
            _ => return None,
        })
    }

    pub fn key(&self) -> &'static str {
        match self {
            Signing::AwsSigV4(_) => "aws_sigv4",
            Signing::OAuth1(_) => "oauth1",
            Signing::Hawk(_) => "hawk",
            Signing::EdgeGrid(_) => "edgegrid",
        }
    }

    /// The scheme's name as the user reads it.
    pub fn label(&self) -> &'static str {
        match self {
            Signing::AwsSigV4(_) => "AWS Signature Version 4",
            Signing::OAuth1(_) => "OAuth 1.0a",
            Signing::Hawk(_) => "Hawk",
            Signing::EdgeGrid(_) => "Akamai EdgeGrid",
        }
    }

    /// `raw` with this scheme's signature, replacing one it had.
    pub fn sign(&self, raw: &[u8], to: Target<'_>, fresh: &Fresh) -> Result<Vec<u8>, SignError> {
        match self {
            Signing::AwsSigV4(c) => Ok(aws_sign(raw, c, fresh.now)),
            Signing::OAuth1(c) => c.sign(raw, to, fresh),
            Signing::Hawk(c) => Ok(c.sign(raw, to, fresh)),
            Signing::EdgeGrid(c) => Ok(c.sign(raw, to, fresh)),
        }
    }

    /// The settings that are secrets, for whoever must keep them out of a
    /// text.
    pub fn secrets(&self) -> Vec<&str> {
        let all: Vec<&str> = match self {
            Signing::AwsSigV4(c) => vec![&c.secret_key, &c.session_token],
            Signing::OAuth1(c) => vec![&c.consumer_secret, &c.token_secret, &c.private_key],
            Signing::Hawk(c) => vec![&c.key],
            Signing::EdgeGrid(c) => vec![&c.client_secret],
        };
        all.into_iter().filter(|s| !s.is_empty()).collect()
    }

    /// Hide the secrets, for an export or an answer to a tool. A
    /// `{{variable}}` reference stays.
    pub fn hide_secrets(&mut self, mask: &str) {
        match self {
            Signing::AwsSigV4(c) => {
                hide(&mut c.access_key, mask);
                hide(&mut c.secret_key, mask);
                hide(&mut c.session_token, mask);
            }
            Signing::OAuth1(c) => {
                hide(&mut c.consumer_secret, mask);
                hide(&mut c.token_secret, mask);
                hide(&mut c.private_key, mask);
            }
            Signing::Hawk(c) => hide(&mut c.key, mask),
            Signing::EdgeGrid(c) => {
                hide(&mut c.client_secret, mask);
                hide(&mut c.access_token, mask);
                hide(&mut c.client_token, mask);
            }
        }
    }

    /// Take from `old`, when it is the same scheme, each secret that is
    /// empty here: a file written without the secrets then changes a rule
    /// without taking its secrets away.
    pub fn keep_secrets_of(&mut self, old: &Signing) {
        fn keep(new: &mut String, old: &str) {
            if new.is_empty() {
                *new = old.to_string();
            }
        }
        match (self, old) {
            (Signing::AwsSigV4(n), Signing::AwsSigV4(o)) => {
                keep(&mut n.access_key, &o.access_key);
                keep(&mut n.secret_key, &o.secret_key);
                keep(&mut n.session_token, &o.session_token);
            }
            (Signing::OAuth1(n), Signing::OAuth1(o)) => {
                keep(&mut n.consumer_secret, &o.consumer_secret);
                keep(&mut n.token_secret, &o.token_secret);
                keep(&mut n.private_key, &o.private_key);
            }
            (Signing::Hawk(n), Signing::Hawk(o)) => keep(&mut n.key, &o.key),
            (Signing::EdgeGrid(n), Signing::EdgeGrid(o)) => {
                keep(&mut n.client_secret, &o.client_secret);
                keep(&mut n.access_token, &o.access_token);
                keep(&mut n.client_token, &o.client_token);
            }
            _ => {}
        }
    }

    /// The settings with every text run through `r` (the API client's
    /// `{{variables}}`).
    pub fn resolved(&self, r: &dyn Fn(&str) -> String) -> Signing {
        match self {
            Signing::AwsSigV4(c) => Signing::AwsSigV4(c.resolved_with(r)),
            Signing::OAuth1(c) => Signing::OAuth1(c.resolved_with(r)),
            Signing::Hawk(c) => Signing::Hawk(c.resolved_with(r)),
            Signing::EdgeGrid(c) => Signing::EdgeGrid(c.resolved_with(r)),
        }
    }
}

/// A secret written into the settings becomes `mask`; a `{{variable}}`
/// reference stays, and the variable's own secrecy covers its value.
pub fn hide(value: &mut String, mask: &str) {
    if !value.is_empty() && !value.contains("{{") {
        *value = mask.to_string();
    }
}

// ------------------------------------------------------------- the request

/// A request taken apart for signing. Header order and the body are kept.
pub(crate) struct Head {
    pub method: String,
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Head {
    pub fn parse(raw: &[u8]) -> Head {
        let parts = util::parse_http(raw);
        let mut first = parts.first.split(' ');
        Head {
            method: first.next().unwrap_or("GET").to_string(),
            target: first.next().unwrap_or("/").to_string(),
            version: first.next().unwrap_or("HTTP/1.1").to_string(),
            headers: parts.headers,
            body: raw[parts.head_len.min(raw.len())..].to_vec(),
        }
    }

    pub fn set(&mut self, name: &str, value: String) {
        self.remove(name);
        self.headers.push((name.to_string(), value));
    }

    pub fn remove(&mut self, name: &str) {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }

    pub fn get(&self, name: &str) -> Option<String> {
        util::get_header(&self.headers, name)
    }

    /// The path with the query, without scheme and authority.
    pub fn resource(&self) -> &str {
        match self.target.split_once("://") {
            Some((_, rest)) => rest.find('/').map_or("/", |i| &rest[i..]),
            None => self.target.as_str(),
        }
    }

    /// The path and the query of the request target.
    pub fn path_query(&self) -> (&str, &str) {
        let target = self.resource();
        target.split_once('?').unwrap_or((target, ""))
    }

    /// The host and the port the server takes the request to be for: the
    /// Host header's, lower case, else the target's. The port is the
    /// scheme's own when none is written.
    pub fn authority(&self, to: Target<'_>) -> (String, u16) {
        let default = if to.https { 443 } else { 80 };
        let Some(host) = self.get("host").filter(|h| !h.trim().is_empty()) else {
            return (to.host.to_ascii_lowercase(), to.port);
        };
        let host = host.trim().to_ascii_lowercase();
        // An IPv6 literal keeps its brackets and its own colons.
        let port_at = match host.rfind(']') {
            Some(end) => host[end..].find(':').map(|i| end + i),
            None => host.rfind(':'),
        };
        match port_at {
            Some(i) => match host[i + 1..].parse() {
                Ok(port) => (host[..i].to_string(), port),
                Err(_) => (host[..i].to_string(), default),
            },
            None => (host, default),
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        let mut head = format!("{} {} {}\r\n", self.method, self.target, self.version);
        for (k, v) in &self.headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    util::hex_encode(&Sha256::digest(data))
}

pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    jwt::hmac_for("HS256", key, data).unwrap_or_default()
}

pub(crate) fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| char::from(b).to_digit(16);
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

/// RFC 3986 encoding of everything but the unreserved characters, and
/// `/` when `keep_slash`.
pub(crate) fn uri_encode(data: &[u8], keep_slash: bool) -> String {
    let mut out = String::with_capacity(data.len());
    for &b in data {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) || (keep_slash && b == b'/') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests;
