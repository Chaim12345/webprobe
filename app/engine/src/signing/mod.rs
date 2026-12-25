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

/// A signing scheme with its settings. Its `Debug` shows no secret.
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

    /// Take from `old` each secret that is empty here, so that a file
    /// written without the secrets changes a rule without taking them
    /// away. Only when `old` is the same scheme used in the same way (for
    /// OAuth 1.0a, the same signature method and place): a file must not
    /// get secrets it did not bring sent somewhere else or sent in the
    /// clear. False when nothing was taken for that reason.
    pub fn keep_secrets_of(&mut self, old: &Signing) -> bool {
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
                if !n.signature_method.eq_ignore_ascii_case(&o.signature_method)
                    || n.in_query != o.in_query
                {
                    return false;
                }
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
            _ => return false,
        }
        true
    }

    /// Whether replacing `old` with this would lose a secret: one that
    /// `old` has and that is empty here. For another scheme than `old`'s
    /// there is nothing of it to lose, and what counts is whether this
    /// one has what it needs.
    pub fn would_lose(&self, old: &Signing) -> bool {
        let lost = |new: &str, old: &str| new.is_empty() && !old.is_empty();
        match (self, old) {
            (Signing::AwsSigV4(n), Signing::AwsSigV4(o)) => {
                lost(&n.access_key, &o.access_key)
                    || lost(&n.secret_key, &o.secret_key)
                    || lost(&n.session_token, &o.session_token)
            }
            (Signing::OAuth1(n), Signing::OAuth1(o)) => {
                lost(&n.consumer_secret, &o.consumer_secret)
                    || lost(&n.token_secret, &o.token_secret)
                    || lost(&n.private_key, &o.private_key)
            }
            (Signing::Hawk(n), Signing::Hawk(o)) => lost(&n.key, &o.key),
            (Signing::EdgeGrid(n), Signing::EdgeGrid(o)) => {
                lost(&n.client_secret, &o.client_secret)
                    || lost(&n.access_token, &o.access_token)
                    || lost(&n.client_token, &o.client_token)
            }
            _ => self.lacks_secrets(),
        }
    }

    /// Whether a secret this scheme needs is empty.
    pub fn lacks_secrets(&self) -> bool {
        match self {
            Signing::AwsSigV4(c) => c.secret_key.is_empty(),
            Signing::OAuth1(c) => {
                if c.signature_method.to_ascii_uppercase().starts_with("RSA") {
                    c.private_key.is_empty()
                } else {
                    c.consumer_secret.is_empty()
                }
            }
            Signing::Hawk(c) => c.key.is_empty(),
            Signing::EdgeGrid(c) => c.client_secret.is_empty(),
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

/// A secret written into the settings becomes `mask`. A value that is one
/// whole `{{variable}}` reference stays: the variable's own secrecy covers
/// its value. A value that only has `{{` somewhere in it is a secret like
/// any other.
pub fn hide(value: &mut String, mask: &str) {
    let text = value.trim();
    let reference = (text.strip_prefix("{{"))
        .and_then(|rest| rest.strip_suffix("}}"))
        .is_some_and(|name| !name.is_empty() && !name.contains(['{', '}']));
    if !value.is_empty() && !reference {
        *value = mask.to_string();
    }
}

/// `Debug` for settings that hold secrets: each field in `secret` is shown
/// as set or empty, never as its value.
pub(crate) fn masked(
    f: &mut std::fmt::Formatter<'_>,
    name: &str,
    shown: &[(&str, &dyn std::fmt::Debug)],
    secret: &[(&str, &str)],
) -> std::fmt::Result {
    let mut out = f.debug_struct(name);
    for (field, value) in shown {
        out.field(field, value);
    }
    for (field, value) in secret {
        out.field(field, &if value.is_empty() { "" } else { "<hidden>" });
    }
    out.finish()
}

// ------------------------------------------------------------- the request

/// A request taken apart for signing, byte for byte: what a scheme does
/// not own goes out as it came in. Intruder and the scanner send requests
/// that are malformed on purpose (a space in the target, bytes that are
/// not UTF-8, a header line without a colon, bare line feeds), and a
/// signature must not repair them.
pub(crate) struct Head {
    pub method: String,
    /// The request line up to and with the space before the target.
    before_target: Vec<u8>,
    target: Vec<u8>,
    /// From the space before the version to the end of the line; empty
    /// for a request line without a version.
    after_target: Vec<u8>,
    /// The end of the request line, and of a header line added here.
    eol: &'static [u8],
    /// Each header line as written, with its own line end.
    lines: Vec<Vec<u8>>,
    /// The empty line that ends the head, as written.
    end: Vec<u8>,
    pub body: Vec<u8>,
}

/// `line` without its line end, and that line end.
fn split_eol(line: &[u8]) -> (&[u8], &'static [u8]) {
    if let Some(text) = line.strip_suffix(b"\r\n") {
        (text, b"\r\n")
    } else if let Some(text) = line.strip_suffix(b"\n") {
        (text, b"\n")
    } else {
        (line, b"")
    }
}

/// The name of a header line; None for a line without a colon and for the
/// continuation of a folded one.
fn line_name(line: &[u8]) -> Option<&[u8]> {
    if line.first().is_some_and(|b| matches!(b, b' ' | b'\t')) {
        return None;
    }
    let colon = line.iter().position(|b| *b == b':')?;
    Some(line[..colon].trim_ascii())
}

impl Head {
    pub fn parse(raw: &[u8]) -> Head {
        let mut rest = raw;
        let mut next = || {
            if rest.is_empty() {
                return None;
            }
            let end = rest
                .iter()
                .position(|b| *b == b'\n')
                .map_or(rest.len(), |i| i + 1);
            let (line, after) = rest.split_at(end);
            rest = after;
            Some(line)
        };
        let (first, eol) = split_eol(next().unwrap_or_default());
        // The method ends at the first space; the version, when there is
        // one, starts after the last.
        let target_at = first
            .iter()
            .position(|b| *b == b' ')
            .map_or(first.len(), |i| i + 1);
        let version_at = (first.iter().rposition(|b| *b == b' '))
            .filter(|i| *i >= target_at && first[*i + 1..].starts_with(b"HTTP/"))
            .unwrap_or(first.len());
        let mut lines = Vec::new();
        let mut end = Vec::new();
        while let Some(line) = next() {
            if split_eol(line).0.is_empty() {
                end = line.to_vec();
                break;
            }
            lines.push(line.to_vec());
        }
        Head {
            method: String::from_utf8_lossy(first[..target_at].trim_ascii()).into_owned(),
            before_target: first[..target_at].to_vec(),
            target: first[target_at..version_at].to_vec(),
            after_target: first[version_at..].to_vec(),
            eol: if eol.is_empty() { b"\r\n" } else { eol },
            lines,
            end,
            body: rest.to_vec(),
        }
    }

    /// The header lines with the name `name` and the continuation lines of
    /// each, as (first, one past the last) indexes.
    fn spans(&self, name: &str) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.lines.len() {
            let mut next = i + 1;
            while next < self.lines.len() && matches!(self.lines[next].first(), Some(b' ' | b'\t'))
            {
                next += 1;
            }
            if line_name(&self.lines[i]).is_some_and(|n| n.eq_ignore_ascii_case(name.as_bytes())) {
                out.push((i, next));
            }
            i = next;
        }
        out
    }

    /// The value of the lines `from..to`: what follows the colon, with a
    /// folded line's continuations joined by a space.
    fn value_of(&self, (from, to): (usize, usize)) -> String {
        let first = split_eol(&self.lines[from]).0;
        let colon = first.iter().position(|b| *b == b':').unwrap_or(first.len());
        let mut value = first[(colon + 1).min(first.len())..].trim_ascii().to_vec();
        for line in &self.lines[from + 1..to] {
            value.push(b' ');
            value.extend_from_slice(split_eol(line).0.trim_ascii());
        }
        String::from_utf8_lossy(&value).into_owned()
    }

    /// Take out every header `name`, then add it with `value` as the last
    /// header. Nothing else of the request changes.
    pub fn set(&mut self, name: &str, value: String) {
        self.remove(name);
        // A head that ended without its empty line gets one.
        if let Some(last) = self.lines.last_mut()
            && split_eol(last).1.is_empty()
        {
            last.extend_from_slice(self.eol);
        }
        if self.end.is_empty() {
            self.end = self.eol.to_vec();
        }
        let mut line = format!("{name}: {value}").into_bytes();
        line.extend_from_slice(self.eol);
        self.lines.push(line);
    }

    pub fn remove(&mut self, name: &str) {
        for (from, to) in self.spans(name).into_iter().rev() {
            self.lines.drain(from..to);
        }
    }

    pub fn get(&self, name: &str) -> Option<String> {
        self.spans(name).first().map(|span| self.value_of(*span))
    }

    /// Every header with a name, as (name, value).
    pub fn headers(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.lines.len() {
            let mut next = i + 1;
            while next < self.lines.len() && matches!(self.lines[next].first(), Some(b' ' | b'\t'))
            {
                next += 1;
            }
            if let Some(name) = line_name(&self.lines[i]) {
                let name = String::from_utf8_lossy(name).into_owned();
                out.push((name, self.value_of((i, next))));
            }
            i = next;
        }
        out
    }

    /// Where the path starts in the target and where its query's `?` is
    /// (the target's length when it has no query). The target is in
    /// absolute form only when it starts with a scheme and `://`: a
    /// `://` further on, in a query, is part of the path or the query.
    fn target_parts(&self) -> (usize, usize) {
        let t = &self.target;
        let scheme = t
            .iter()
            .position(|b| !b.is_ascii_alphanumeric() && !b"+-.".contains(b));
        let path_at = match scheme {
            Some(at) if at > 0 && t[at..].starts_with(b"://") => {
                let authority = at + 3;
                (t[authority..].iter())
                    .position(|b| matches!(b, b'/' | b'?' | b'#'))
                    .map_or(t.len(), |i| authority + i)
            }
            _ => 0,
        };
        let query_at = (t[path_at..].iter())
            .position(|b| *b == b'?')
            .map_or(t.len(), |i| path_at + i);
        (path_at, query_at)
    }

    /// The path and the query of the request target. An absolute target
    /// without a path has the path `/`.
    pub fn path_query(&self) -> (&[u8], &[u8]) {
        let (path_at, query_at) = self.target_parts();
        let path = &self.target[path_at..query_at];
        let query = self.target.get(query_at + 1..).unwrap_or_default();
        (if path.is_empty() { b"/" } else { path }, query)
    }

    /// The path with the query, without scheme and authority.
    pub fn resource(&self) -> Vec<u8> {
        let (path, _) = self.path_query();
        let (_, query_at) = self.target_parts();
        [path, &self.target[query_at..]].concat()
    }

    /// Put `query` in the place of the target's query; an empty one takes
    /// the `?` out too. The rest of the target stays as it is.
    pub fn set_query(&mut self, query: &[u8]) {
        let (_, query_at) = self.target_parts();
        self.target.truncate(query_at);
        if !query.is_empty() {
            self.target.push(b'?');
            self.target.extend_from_slice(query);
        }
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
        let mut out = self.before_target;
        out.extend_from_slice(&self.target);
        out.extend_from_slice(&self.after_target);
        if !self.lines.is_empty() || !self.end.is_empty() || !self.body.is_empty() {
            out.extend_from_slice(self.eol);
        }
        for line in &self.lines {
            out.extend_from_slice(line);
        }
        out.extend_from_slice(&self.end);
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

pub(crate) fn percent_decode(bytes: &[u8]) -> Vec<u8> {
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

/// `name=value` pairs split at `&`, each side as written.
pub(crate) fn pairs(query: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    query
        .split(|b| *b == b'&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.iter().position(|b| *b == b'=') {
            Some(at) => (&p[..at], &p[at + 1..]),
            None => (p, &p[p.len()..]),
        })
}

#[cfg(test)]
mod tests;
