//! The pure half of the authorization matrix: the request one identity (or
//! nobody) sends, the verdict on what came back, and the copy of a message
//! with its credentials taken out for anything that leaves the session.

use std::collections::{BTreeSet, HashMap};

use webprobe_support::compare::{Kind, Unit, compare};
use webprobe_support::util;

use super::{Identity, Place, ValueRule, Verdict};
use crate::api_client::decoded_body;

/// What stands in for a credential in a saved or exported message.
pub const REDACTED: &str = "[redacted]";

/// Bodies at least this alike (percent of bytes in common) count as the same
/// answer.
pub const SIMILAR_PERCENT: u8 = 95;

/// How much of a body is compared in order. The rest is compared by the
/// words it holds, which stays quick however long it is.
const COMPARE_BYTES: usize = 64 * 1024;

/// Header names holding any of these are taken for a session or a key. It is
/// wide on purpose: a header left in the no-credential request by mistake
/// reads as "anyone gets this".
const CREDENTIAL_PARTS: [&str; 8] = [
    "cookie", "auth", "token", "session", "api-key", "apikey", "jwt", "secret",
];

/// Conditional and compression headers: a 304 or a packed body cannot be
/// compared with the recorded answer.
const NOT_REPLAYED: [&str; 3] = ["if-none-match", "if-modified-since", "accept-encoding"];

/// Query parameter names that usually carry a credential.
const CREDENTIAL_PARAMS: [&str; 9] = [
    "access_token",
    "token",
    "api_key",
    "apikey",
    "session",
    "sessionid",
    "sid",
    "jwt",
    "auth",
];

/// Whether the header `name` carries a credential: by its name, or because
/// an identity sets it or removes it (`named`, lower case).
pub fn is_credential_header(name: &str, named: &BTreeSet<String>) -> bool {
    let name = name.to_ascii_lowercase();
    named.contains(&name) || CREDENTIAL_PARTS.iter().any(|p| name.contains(p))
}

/// Every header the identities name, lower case: all of them are taken off
/// the request before any identity's own are put on, so that no replay
/// inherits the original sender's session or another identity's.
pub fn named_headers(identities: &[Identity]) -> BTreeSet<String> {
    identities
        .iter()
        .flat_map(|i| {
            i.headers
                .iter()
                .map(|h| h.name.as_str())
                .chain(i.remove.iter().map(String::as_str))
                .chain(
                    i.rules
                        .iter()
                        .filter(|r| r.into == Place::Header)
                        .map(ValueRule::field),
                )
        })
        .map(|n| n.trim().to_ascii_lowercase())
        .collect()
}

/// What names a header or parameter as a cross-site request forgery token.
const TOKEN_PARTS: [&str; 4] = [
    "csrf",
    "xsrf",
    "authenticity_token",
    "requestverificationtoken",
];

/// The CSRF token header or parameter of `raw` that `identity` supplies
/// neither by a header of its own nor by a rule.
pub fn unsupplied_token(raw: &[u8], identity: &Identity) -> Option<String> {
    let headers = util::parse_http(raw).headers.into_iter().map(|(n, _)| n);
    let params = crate::macros::param_names(raw);
    headers.chain(params).find(|name| {
        let lower = name.to_ascii_lowercase();
        TOKEN_PARTS.iter().any(|p| lower.contains(p))
            && !identity
                .headers
                .iter()
                .any(|h| h.name.trim().eq_ignore_ascii_case(name))
            && !identity.rules.iter().any(|r| match r.into {
                Place::Header | Place::Parameter => r.field().eq_ignore_ascii_case(name),
                Place::Placeholder => util::find_sub(raw, r.field().as_bytes()).is_some(),
                Place::Cookie => false,
            })
            && !identity.remove_params.contains(name)
    })
}

/// The head lines of `raw` (line ends removed) and everything after the
/// blank line, byte for byte.
pub(super) fn split_message(raw: &[u8]) -> (Vec<&[u8]>, &[u8]) {
    let mut lines = Vec::new();
    let mut at = 0;
    while at < raw.len() {
        let end = raw[at..]
            .iter()
            .position(|b| *b == b'\n')
            .map_or(raw.len(), |i| at + i + 1);
        let mut line = &raw[at..end];
        while let [rest @ .., b'\r' | b'\n'] = line {
            line = rest;
        }
        at = end;
        if line.is_empty() {
            break;
        }
        lines.push(line);
    }
    (lines, &raw[at..])
}

fn header_name(line: &[u8]) -> String {
    let colon = line.iter().position(|b| *b == b':').unwrap_or(line.len());
    String::from_utf8_lossy(&line[..colon]).trim().to_string()
}

fn is_continuation(line: &[u8]) -> bool {
    matches!(line.first(), Some(b' ' | b'\t'))
}

fn push_line(out: &mut Vec<u8>, line: &[u8]) {
    out.extend_from_slice(line);
    out.extend_from_slice(b"\r\n");
}

/// Rewrite the headers of `raw`: `keep` says which stay, `add` go after
/// them. The request line and the body are not touched.
fn rewrite_headers(raw: &[u8], keep: impl Fn(&str) -> bool, add: &[(String, String)]) -> Vec<u8> {
    let (lines, body) = split_message(raw);
    let mut out = Vec::with_capacity(raw.len());
    let mut kept = true;
    for (i, line) in lines.iter().enumerate() {
        if i > 0 && !is_continuation(line) {
            kept = keep(&header_name(line));
        }
        if i == 0 || kept {
            push_line(&mut out, line);
        }
    }
    for (name, value) in add {
        push_line(&mut out, format!("{name}: {value}").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// The recorded request with only what cannot be compared taken off: used to
/// fetch a fresh original when the recorded answer is missing.
pub fn request_as_recorded(raw: &[u8]) -> Vec<u8> {
    rewrite_headers(
        raw,
        |name| !NOT_REPLAYED.iter().any(|h| name.eq_ignore_ascii_case(h)),
        &[],
    )
}

/// The request `identity` sends, or with `None` the request nobody is
/// signed in for: every credential header is removed first.
pub fn request_as(raw: &[u8], identity: Option<&Identity>, named: &BTreeSet<String>) -> Vec<u8> {
    let mut add = Vec::new();
    if let Some(identity) = identity {
        if !identity.cookies.trim().is_empty() {
            add.push(("Cookie".to_string(), identity.cookies.trim().to_string()));
        }
        add.extend(
            identity
                .headers
                .iter()
                .map(|h| (h.name.trim().to_string(), h.value.trim().to_string())),
        );
    }
    rewrite_headers(
        raw,
        |name| {
            !is_credential_header(name, named)
                && !NOT_REPLAYED.iter().any(|h| name.eq_ignore_ascii_case(h))
        },
        &add,
    )
}

/// The message with the values of its credential headers replaced; the body
/// is kept.
pub fn redacted(raw: &[u8], named: &BTreeSet<String>) -> Vec<u8> {
    let (lines, body) = split_message(raw);
    let mut out = Vec::with_capacity(raw.len());
    let mut hidden = false;
    for (i, line) in lines.iter().enumerate() {
        if i == 0 {
            push_line(&mut out, line);
        } else if !is_continuation(line) {
            let name = header_name(line);
            hidden = is_credential_header(&name, named);
            // A challenge names a scheme, not a secret.
            hidden &= !name.to_ascii_lowercase().ends_with("-authenticate");
            if hidden {
                push_line(&mut out, format!("{name}: {REDACTED}").as_bytes());
            } else {
                push_line(&mut out, line);
            }
        } else if !hidden {
            push_line(&mut out, line);
        }
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// Whether the query string of `target` has a parameter that usually holds a
/// credential: it goes to every identity and to nobody alike.
pub fn url_carries_credential(target: &str) -> bool {
    let Some((_, query)) = target.split_once('?') else {
        return false;
    };
    query
        .split('&')
        .any(|pair| is_credential_param(pair.split('=').next().unwrap_or("")))
}

/// Whether the name of a parameter says that its value is a secret. Wider
/// than [`is_credential_param`]: hiding too much does no harm.
pub fn names_secret(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    is_credential_param(name)
        || CREDENTIAL_PARTS.iter().any(|p| lower.contains(p))
        || ["pass", "pwd"].iter().any(|p| lower.contains(p))
}

/// Whether a parameter called `name` usually holds a credential.
pub fn is_credential_param(name: &str) -> bool {
    CREDENTIAL_PARAMS.contains(&name.to_ascii_lowercase().as_str())
}

/// The bytes of the words `a` and `b` both have, wherever they stand.
fn in_common(a: &[u8], b: &[u8]) -> usize {
    // A run of letters and digits is a word, and so is any other byte.
    fn words(text: &[u8]) -> impl Iterator<Item = &[u8]> {
        text.chunk_by(|x, y| x.is_ascii_alphanumeric() && y.is_ascii_alphanumeric())
    }
    let mut left: HashMap<&[u8], usize> = HashMap::new();
    for word in words(b) {
        *left.entry(word).or_default() += 1;
    }
    let mut bytes = 0;
    for word in words(a) {
        if let Some(n) = left.get_mut(word)
            && *n > 0
        {
            *n -= 1;
            bytes += word.len();
        }
    }
    bytes
}

/// How alike two bodies are, in percent.
pub fn similarity(a: &[u8], b: &[u8]) -> u8 {
    if a == b {
        return 100;
    }
    let (short, long) = (a.len().min(b.len()), a.len().max(b.len()));
    // Under half the length cannot be the same answer: skip the diff.
    if short * 2 < long {
        return (short * 100 / long.max(1)) as u8;
    }
    let (a_head, a_rest) = a.split_at(a.len().min(COMPARE_BYTES));
    let (b_head, b_rest) = b.split_at(b.len().min(COMPARE_BYTES));
    let same: usize = compare(a_head, b_head, Unit::Words)
        .left
        .iter()
        .filter(|s| s.kind == Kind::Same)
        .map(|s| s.raw.len())
        .sum();
    let same = same + in_common(a_rest, b_rest);
    // 100 is kept for equal bodies.
    (same * 200 / (a.len() + b.len()).max(1)).min(99) as u8
}

/// The status code of a response, 0 when it has none.
pub fn status(resp: &[u8]) -> u16 {
    crate::resource_pool::status_of(resp).unwrap_or(0)
}

/// The length of a response's body as the server meant it.
pub fn body_length(resp: &[u8]) -> usize {
    decoded_body(resp).len()
}

/// The verdict on `answer` next to `original`, the similarity in percent and
/// a reason when the verdict needs one.
pub fn verdict(original: &[u8], answer: &[u8]) -> (Verdict, u8, &'static str) {
    let (was, now) = (status(original), status(answer));
    let alike = similarity(&decoded_body(original), &decoded_body(answer));
    let succeeded = (200..300).contains(&was);
    if matches!(now, 401 | 403 | 407) {
        return (Verdict::Refused, alike, "");
    }
    if now == 429 {
        return (Verdict::Failed, alike, "rate limited (429): run it again");
    }
    if succeeded && (300..400).contains(&now) {
        return (Verdict::Refused, alike, "redirected away");
    }
    if succeeded && now == 404 {
        return (Verdict::Refused, alike, "not found for this caller");
    }
    if was >= 400 {
        return (
            Verdict::Different,
            alike,
            "the original answer was an error, so there is nothing to match",
        );
    }
    if now == was && alike >= SIMILAR_PERCENT {
        // A redirect is only the same answer when it goes to the same place.
        if (300..400).contains(&was) && location(original) != location(answer) {
            return (Verdict::Different, alike, "redirects elsewhere");
        }
        return (Verdict::Same, alike, "");
    }
    (Verdict::Different, alike, "")
}

fn location(resp: &[u8]) -> Option<String> {
    util::get_header(&util::parse_http(resp).headers, "Location")
}
