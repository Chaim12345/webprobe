//! Where an HTTP message holds ViewState: the `__VIEWSTATE` and
//! `__EVENTVALIDATION` parameters of a request (query, URL-encoded body or
//! multipart body) and the hidden fields of a page, with what the page says
//! beside them (`__VIEWSTATEGENERATOR`, `__VIEWSTATEENCRYPTED`).

use std::sync::LazyLock;

use regex::bytes::Regex;
use webprobe_support::util;

/// The fields that hold serialized state.
const STATE_FIELDS: [&str; 2] = ["__VIEWSTATE", "__EVENTVALIDATION"];
const GENERATOR: &str = "__VIEWSTATEGENERATOR";
const ENCRYPTED: &str = "__VIEWSTATEENCRYPTED";
const FIELD_COUNT: &str = "__VIEWSTATEFIELDCOUNT";

/// Most bytes of a message searched for fields.
pub const SCAN_MAX_BYTES: usize = 32 << 20;

/// How a value is written where it sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coding {
    /// Percent-encoded: a query string or a URL-encoded body.
    Url,
    /// An HTML attribute.
    Html,
    /// As it is: a multipart part.
    Plain,
}

/// One field that holds serialized state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    /// Where it sits, in words: "URL query", "body", "page".
    pub place: &'static str,
    /// The bytes of the message its value takes; `None` when the body had
    /// to be decoded to find it, so it cannot be written back.
    pub span: Option<(usize, usize)>,
    pub coding: Coding,
    /// The value with its coding undone: Base64 text.
    pub value: String,
}

impl Field {
    pub fn label(&self) -> String {
        format!("{} ({})", self.name, self.place)
    }
}

/// What a message holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    pub fields: Vec<Field>,
    /// `__VIEWSTATEGENERATOR`: eight hex digits.
    pub generator: Option<String>,
    /// The page sent `__VIEWSTATEENCRYPTED`.
    pub says_encrypted: bool,
    /// `__VIEWSTATEFIELDCOUNT`: the state is split over that many fields,
    /// and `__VIEWSTATE` is only the first piece.
    pub split: Option<String>,
}

impl Found {
    fn note(&mut self, name: &str, value: &str) {
        match name {
            GENERATOR => self.generator = Some(value.trim().to_string()),
            ENCRYPTED => self.says_encrypted = true,
            FIELD_COUNT => self.split = Some(value.trim().to_string()),
            _ => {}
        }
    }

    fn take(&mut self, name: &str, raw: &[u8], at: usize, coding: Coding, place: &'static str) {
        let value = match coding {
            Coding::Url => util::url_decode_bytes(raw),
            Coding::Html => util::html_decode(&String::from_utf8_lossy(raw)).into_bytes(),
            Coding::Plain => raw.to_vec(),
        };
        let value = String::from_utf8_lossy(&value).into_owned();
        if STATE_FIELDS.contains(&name) {
            self.fields.push(Field {
                name: name.to_string(),
                place,
                span: Some((at, at + raw.len())),
                coding,
                value,
            });
        } else {
            self.note(name, &value);
        }
    }

    /// `name=value` pairs separated by `&`, starting at byte `base`.
    fn pairs(&mut self, text: &[u8], base: usize, place: &'static str) {
        let mut at = 0;
        for pair in text.split(|&b| b == b'&') {
            let eq = pair.iter().position(|&b| b == b'=');
            let (name, value) = match eq {
                Some(eq) => (&pair[..eq], &pair[eq + 1..]),
                None => (pair, &pair[pair.len()..]),
            };
            // Only names that start as ours are worth decoding.
            if name.starts_with(b"__") || name.starts_with(b"%5F") || name.starts_with(b"%5f") {
                let name = String::from_utf8_lossy(&util::url_decode_bytes(name)).into_owned();
                let value_at = base + at + eq.map_or(pair.len(), |eq| eq + 1);
                self.take(&name, value, value_at, Coding::Url, place);
            }
            at += pair.len() + 1;
        }
    }

    /// The parts of a multipart body that starts at byte `base`.
    fn multipart(&mut self, body: &[u8], base: usize, boundary: &str) {
        let mark = format!("--{boundary}").into_bytes();
        let mut at = 0;
        while let Some(found) = util::find_sub(&body[at..], &mark) {
            let part = at + found + mark.len();
            let Some(head_end) = util::find_sub(&body[part..], b"\r\n\r\n") else {
                break;
            };
            let head = String::from_utf8_lossy(&body[part..part + head_end]);
            let start = part + head_end + 4;
            let end = util::find_sub(&body[start..], &mark)
                .map_or(body.len(), |i| start + i)
                .saturating_sub(2)
                .max(start);
            if let Some(name) = part_name(&head) {
                self.take(
                    &name,
                    &body[start..end],
                    base + start,
                    Coding::Plain,
                    "multipart body",
                );
            }
            at = start;
        }
    }

    /// The hidden fields of a page that starts at byte `base`; `None` when
    /// the page is a decoded copy.
    fn page(&mut self, html: &[u8], base: Option<usize>) {
        for tag in INPUT.find_iter(html) {
            let Some(name) = attr(tag.as_bytes(), b"name") else {
                continue;
            };
            let name = String::from_utf8_lossy(&tag.as_bytes()[name.0..name.1]).into_owned();
            if !name.starts_with("__") {
                continue;
            }
            let (from, to) = attr(tag.as_bytes(), b"value").unwrap_or((0, 0));
            let before = self.fields.len();
            self.take(
                &name,
                &tag.as_bytes()[from..to],
                tag.start() + from + base.unwrap_or(0),
                Coding::Html,
                "page",
            );
            if base.is_none() || (from, to) == (0, 0) {
                for f in &mut self.fields[before..] {
                    f.span = None;
                }
            }
        }
    }
}

static INPUT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is-u)<input\b[^>]*>").expect("a fixed pattern"));

/// The byte range of an attribute's value inside a tag.
fn attr(tag: &[u8], name: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i < tag.len() {
        // An attribute name starts after white space or a quote.
        let boundary =
            i > 0 && (tag[i - 1].is_ascii_whitespace() || matches!(tag[i - 1], b'"' | b'\''));
        if boundary
            && tag.len() - i > name.len()
            && tag[i..i + name.len()].eq_ignore_ascii_case(name)
        {
            let mut j = i + name.len();
            while tag.get(j).is_some_and(u8::is_ascii_whitespace) {
                j += 1;
            }
            if tag.get(j) == Some(&b'=') {
                j += 1;
                while tag.get(j).is_some_and(u8::is_ascii_whitespace) {
                    j += 1;
                }
                return Some(match tag.get(j) {
                    Some(&q @ (b'"' | b'\'')) => {
                        let end = tag[j + 1..].iter().position(|&b| b == q)? + j + 1;
                        (j + 1, end)
                    }
                    _ => {
                        let len = tag[j..]
                            .iter()
                            .position(|&b| b.is_ascii_whitespace() || b == b'>' || b == b'/')
                            .unwrap_or(tag.len() - j);
                        (j, j + len)
                    }
                });
            }
        }
        // Skip a quoted value whole, so text inside it is not an attribute.
        if matches!(tag[i], b'"' | b'\'')
            && let Some(len) = tag[i + 1..].iter().position(|&b| b == tag[i])
        {
            i += len + 1;
        }
        i += 1;
    }
    None
}

/// The `name` of a multipart part, from its headers.
fn part_name(head: &str) -> Option<String> {
    let line = head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("content-disposition:"))?;
    let at = line.find("name=\"").filter(|&i| {
        // Not the tail of `filename="`.
        !line[..i].ends_with("file")
    })?;
    let rest = &line[at + 6..];
    Some(rest[..rest.find('"')?].to_string())
}

/// The serialized state a request or response holds.
pub fn find(message: &[u8]) -> Found {
    let mut found = Found::default();
    let message = &message[..message.len().min(SCAN_MAX_BYTES)];
    let parts = util::parse_http(message);
    let head_len = parts.head_len.min(message.len());
    let body = &message[head_len..];
    let header = |name: &str| util::get_header(&parts.headers, name).unwrap_or_default();
    if parts.first.starts_with("HTTP/") {
        let encoded = !header("content-encoding").is_empty()
            || header("transfer-encoding")
                .to_ascii_lowercase()
                .contains("chunked");
        if encoded {
            let plain = webprobe_codec::codec::decoded_body(message);
            found.page(&plain[..plain.len().min(SCAN_MAX_BYTES)], None);
        } else {
            found.page(body, Some(head_len));
        }
        return found;
    }
    // The request line: METHOD target VERSION.
    let line_end = message
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(message.len());
    let line = &message[..line_end];
    if let Some(q) = line.iter().position(|&b| b == b'?') {
        let end = line[q..]
            .iter()
            .position(|&b| b == b' ' || b == b'#')
            .map_or(line.len(), |i| q + i);
        found.pairs(&line[q + 1..end], q + 1, "URL query");
    }
    let content_type = header("content-type");
    let lower = content_type.to_ascii_lowercase();
    if lower.starts_with("multipart/") {
        if let Some(at) = lower.find("boundary=") {
            let boundary = content_type[at + 9..]
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"');
            if !boundary.is_empty() {
                found.multipart(body, head_len, boundary);
            }
        }
    } else if lower.is_empty() || lower.contains("x-www-form-urlencoded") {
        found.pairs(body, head_len, "body");
    }
    found
}

fn coded(value: &str, coding: Coding) -> Vec<u8> {
    match coding {
        // Base64's three characters that mean something in a form.
        Coding::Url => value
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D")
            .into_bytes(),
        Coding::Html | Coding::Plain => value.as_bytes().to_vec(),
    }
}

/// `message` with `field` holding `value` (Base64 text), and its
/// Content-Length following a change in the body. `None` when the field
/// cannot be written: it was found in a decoded copy, or the message is no
/// longer the one it was found in.
pub fn replace(message: &[u8], field: &Field, value: &str) -> Option<Vec<u8>> {
    let (start, end) = field.span?;
    if end > message.len() || start > end {
        return None;
    }
    let mut out = message[..start].to_vec();
    out.extend(coded(value, field.coding));
    out.extend_from_slice(&message[end..]);
    let head_len = util::parse_http(message).head_len;
    if start < head_len {
        return Some(out);
    }
    let old = message.len() - head_len;
    let new = out.len() - head_len;
    let mut from = 0;
    for line in message[..head_len].split_inclusive(|&b| b == b'\n') {
        if let Some(colon) = line.iter().position(|&b| b == b':')
            && line[..colon].eq_ignore_ascii_case(b"content-length")
        {
            let text = String::from_utf8_lossy(&line[colon + 1..]);
            let digits = text.trim();
            // A length that was wrong before is left as it was.
            if digits.parse::<usize>() == Ok(old) {
                let at = from + colon + 1 + text.find(digits).unwrap_or(0);
                out.splice(at..at + digits.len(), new.to_string().into_bytes());
            }
            break;
        }
        from += line.len();
    }
    Some(out)
}
