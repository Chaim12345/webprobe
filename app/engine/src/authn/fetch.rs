//! A token fetched with a request of its own (Burp's "dynamic" bearer token
//! and API key): what is sent, and where the token is in the answer.

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use serde_json::Value;

use super::oauth2::{OAuthError, TokenAnswer, TokenRequest, endpoint};
use crate::signing::masked;

#[derive(Clone, PartialEq, Eq)]
pub struct Fetch {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// A JSON field or dot-separated path, an XPath expression or a header's
    /// name; empty: the whole body.
    pub path: String,
    /// Fetch again after this many seconds; 0: when the token ends, if it
    /// says when, or is refused.
    pub refresh_secs: u64,
}

impl Default for Fetch {
    fn default() -> Fetch {
        Fetch {
            url: String::new(),
            method: "POST".into(),
            headers: Vec::new(),
            body: String::new(),
            path: String::new(),
            refresh_secs: 0,
        }
    }
}

/// Parameters of a token or authorization URL whose value is not a secret:
/// it says which version, tenant or flow is asked for. Any other may be one.
const PLAIN_PARAMETERS: [&str; 18] = [
    "api-version",
    "api_version",
    "aud",
    "audience",
    "client_id",
    "format",
    "grant_type",
    "lang",
    "locale",
    "prompt",
    "realm",
    "redirect_uri",
    "region",
    "response_mode",
    "response_type",
    "scope",
    "tenant",
    "version",
];

/// Give each value in the query of `url` that may be a secret to `each`,
/// which may change it. A part without a `=` is a value: it may be the key
/// itself.
pub(crate) fn for_each_query_secret(url: &mut String, each: &mut dyn FnMut(&mut String)) {
    let Some((before, query)) = url.split_once('?') else {
        return;
    };
    let parts: Vec<String> = (query.split('&'))
        .map(|part| {
            let (name, value) = match part.split_once('=') {
                Some((name, value)) => (format!("{name}="), value),
                None => (String::new(), part),
            };
            let mut value = value.to_string();
            let plain = name.trim_end_matches('=');
            if !(PLAIN_PARAMETERS.iter()).any(|known| plain.eq_ignore_ascii_case(known)) {
                each(&mut value);
            }
            name + &value
        })
        .collect();
    *url = format!("{before}?{}", parts.join("&"));
}

/// `url` without the secrets in its query, for `Debug`.
pub(super) fn shown_url(url: &str) -> String {
    let mut url = url.to_string();
    for_each_query_secret(&mut url, &mut |value| crate::signing::hide(value, "***"));
    url
}

impl std::fmt::Debug for Fetch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        let shown: [(&str, &dyn std::fmt::Debug); 4] = [
            ("url", &shown_url(&self.url)),
            ("method", &self.method),
            ("headers", &names),
            ("path", &self.path),
        ];
        masked(f, "Fetch", &shown, &[("body", &self.body)])
    }
}

impl Fetch {
    /// The body has the password, usually, and a header may have a key.
    pub(super) fn secret_fields(&mut self) -> Vec<&mut String> {
        let mut out = vec![&mut self.body];
        out.extend(self.headers.iter_mut().map(|(_, value)| value));
        out
    }

    /// Every text run through `r`, but not a JSON body.
    pub(super) fn resolved_with(&self, r: &dyn Fn(&str) -> String) -> Fetch {
        let json = self.body.trim_start().starts_with(['{', '[']);
        Fetch {
            url: r(&self.url),
            method: self.method.clone(),
            headers: (self.headers.iter())
                .map(|(name, value)| (name.clone(), r(value)))
                .collect(),
            body: if json {
                self.body.clone()
            } else {
                r(&self.body)
            },
            path: self.path.clone(),
            refresh_secs: self.refresh_secs,
        }
    }

    pub(super) fn request(&self) -> Result<TokenRequest, OAuthError> {
        if self.url.is_empty() {
            return Err(OAuthError::Missing("a token request URL"));
        }
        let to = endpoint(&self.url)?;
        let method = match self.method.trim() {
            "" => "POST",
            method => method,
        };
        let odd = |s: &str| s.chars().any(char::is_control);
        if method.contains(' ') || odd(method) || self.headers.iter().any(|(n, v)| odd(n) || odd(v))
        {
            return Err(OAuthError::Refused(
                "its method or a header has a line end".into(),
            ));
        }
        let has =
            |name: &str| (self.headers.iter()).any(|(n, _)| n.trim().eq_ignore_ascii_case(name));
        let mut head = format!("{method} {} HTTP/1.1\r\n", to.target);
        if !has("host") {
            head.push_str(&format!("Host: {}\r\n", to.authority));
        }
        for (name, value) in &self.headers {
            head.push_str(&format!("{}: {value}\r\n", name.trim()));
        }
        if !self.body.is_empty() && !has("content-type") {
            let kind = if self.body.trim_start().starts_with(['{', '[']) {
                "application/json"
            } else {
                "application/x-www-form-urlencoded"
            };
            head.push_str(&format!("Content-Type: {kind}\r\n"));
        }
        if !has("content-length") && (!self.body.is_empty() || method != "GET") {
            head.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        Ok(TokenRequest {
            https: to.https,
            host: to.host,
            port: to.port,
            raw: format!("{head}\r\n{}", self.body).into_bytes(),
        })
    }

    /// The token in `answer`.
    pub(super) fn token_in(&self, answer: &TokenAnswer) -> Result<String, OAuthError> {
        let path = self.path.trim();
        let missing = || OAuthError::NotFound(path.to_string());
        let found = if path.is_empty() {
            String::from_utf8_lossy(&answer.body).into_owned()
        } else if path.starts_with('/') {
            in_xml(&answer.body, path).ok_or_else(missing)?
        } else {
            in_json(&answer.body, path)
                .or_else(|| {
                    (answer.headers.iter())
                        .find(|(name, _)| name.eq_ignore_ascii_case(path))
                        .map(|(_, value)| value.clone())
                })
                .ok_or_else(missing)?
        };
        let token = found.trim();
        if token.is_empty() || token.chars().any(char::is_control) {
            return Err(missing());
        }
        Ok(token.to_string())
    }
}

/// The text or number at a dot-separated path; a number in it is a place in
/// a list.
fn in_json(body: &[u8], path: &str) -> Option<String> {
    let doc: Value = serde_json::from_slice(body).ok()?;
    let step = |at: &Value, name: &str| {
        at.get(name)
            .or_else(|| at.get(name.parse::<usize>().ok()?))
            .cloned()
    };
    // A field may have a dot in its name.
    let found =
        step(&doc, path).or_else(|| path.split('.').try_fold(doc, |at, name| step(&at, name)))?;
    match found {
        Value::String(s) => Some(s),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// One step of a path: whether it may be further down, and the name.
type Step<'a> = (bool, &'a str);

/// The text of the first element (or the attribute, for `@name` at the end)
/// at an XPath of names: `/a/b`, `//b`, `*`, `text()`. Prefixes are not
/// compared. None for an expression with more in it.
fn in_xml(body: &[u8], path: &str) -> Option<String> {
    let mut steps: Vec<Step<'_>> = Vec::new();
    let mut deep = false;
    for part in path.split('/').skip(1) {
        if part.is_empty() {
            deep = true;
            continue;
        }
        steps.push((deep, part));
        deep = false;
    }
    if steps.last().is_some_and(|(_, name)| *name == "text()") {
        steps.pop();
    }
    let attribute = (steps.last().copied())
        .and_then(|(_, name)| name.strip_prefix('@'))
        .inspect(|_| {
            steps.pop();
        });
    let local = |name: &str| name.rsplit(':').next().unwrap_or(name).to_string();
    let steps: Vec<(bool, String)> = (steps.into_iter())
        .map(|(deep, name)| (deep, local(name)))
        .collect();
    let plain = |name: &str| {
        name == "*" || !name.is_empty() && !name.contains(['[', ']', '(', ')', '@', '='])
    };
    if steps.is_empty() || !steps.iter().all(|(_, name)| plain(name)) {
        return None;
    }
    let value_of = |e: &BytesStart<'_>| -> Option<String> {
        let wanted = attribute?;
        let found = (e.attributes().flatten())
            .find(|a| a.key.local_name().as_ref() == local(wanted).as_bytes())?;
        Some(
            quick_xml::escape::unescape(std::str::from_utf8(&found.value).ok()?)
                .ok()?
                .into_owned(),
        )
    };
    let mut reader = Reader::from_reader(body);
    let mut stack: Vec<String> = Vec::new();
    // The text so far, and how deep the element is.
    let mut taking: Option<(String, usize)> = None;
    loop {
        match reader.read_event().ok()? {
            Event::Start(e) => {
                stack.push(String::from_utf8_lossy(e.local_name().as_ref()).into_owned());
                if taking.is_none() && matches(&steps, &stack) {
                    if attribute.is_none() {
                        taking = Some((String::new(), stack.len()));
                    } else if let Some(value) = value_of(&e) {
                        return Some(value);
                    }
                }
            }
            Event::Empty(e) => {
                stack.push(String::from_utf8_lossy(e.local_name().as_ref()).into_owned());
                if matches(&steps, &stack)
                    && let Some(value) = value_of(&e)
                {
                    return Some(value);
                }
                stack.pop();
            }
            Event::End(_) => {
                if let Some((text, _)) = taking.take_if(|(_, depth)| *depth == stack.len()) {
                    return Some(text);
                }
                stack.pop();
            }
            Event::Text(t) => {
                if let Some((text, _)) = &mut taking {
                    text.push_str(&t.decode().ok()?);
                }
            }
            Event::GeneralRef(r) => {
                if let Some((text, _)) = &mut taking {
                    let name = r.decode().ok()?;
                    text.push_str(&quick_xml::escape::unescape(&format!("&{name};")).ok()?);
                }
            }
            Event::CData(t) => {
                if let Some((text, _)) = &mut taking {
                    text.push_str(std::str::from_utf8(&t).ok()?);
                }
            }
            Event::Eof => return None,
            _ => {}
        }
    }
}

/// Whether the element at the end of `stack` is at `steps`.
fn matches(steps: &[(bool, String)], stack: &[String]) -> bool {
    let Some(((deep, name), rest)) = steps.split_last() else {
        return stack.is_empty();
    };
    let Some((last, above)) = stack.split_last() else {
        return false;
    };
    if name != "*" && name != last {
        return false;
    }
    if *deep {
        (0..=above.len()).any(|n| matches(rest, &above[..n]))
    } else {
        matches(rest, above)
    }
}
