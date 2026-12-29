//! NX-7: what an identity takes from the application itself. A login
//! request, sent as that identity before its first replay and again when its
//! session is judged expired, and rules that read values (a CSRF token, a
//! session cookie, a bearer token) from the answers and put them into the
//! replays.
//!
//! The values live in [`Sessions`], in memory, for one run. Nothing here is
//! serialized, and [`Sessions::scrub`] takes every value out of the messages
//! a row keeps, so that no save, report, tool answer or log can hold one.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use webprobe_session::cookie_jar::CookieJar;
use webprobe_support::util;

use super::message::{REDACTED, names_secret, redacted};
use super::{AuthzError, Identity, header_name_is_valid, params};
use crate::api_client::decoded_body;
use crate::intruder_run::ExtractItem;
use crate::macros;

/// Rules of one identity at most.
pub const MAX_RULES: usize = 16;
/// Characters of one value at most.
const MAX_VALUE: usize = 4096;
/// Shorter values are not taken out of kept messages: replacing every "1"
/// would ruin the evidence and protect nothing.
const MIN_SECRET: usize = 4;
/// What a template replaces with the value.
const HOLE: &str = "{value}";

/// Where a rule reads its value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// A response header.
    Header,
    /// A cookie the answers have set.
    #[default]
    Cookie,
    /// A regular expression with one group, over the response body.
    Regex,
    /// A JSON pointer into the response body.
    Json,
    /// A form field or JSON member of the response body, by name.
    Field,
    /// Nothing is read: the value is the expression itself.
    Fixed,
}

impl Source {
    pub const ALL: [Source; 6] = [
        Source::Header,
        Source::Cookie,
        Source::Regex,
        Source::Json,
        Source::Field,
        Source::Fixed,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Source::Header => "Response header",
            Source::Cookie => "Cookie",
            Source::Regex => "Body regex (one group)",
            Source::Json => "JSON pointer",
            Source::Field => "Form field or JSON member",
            Source::Fixed => "Fixed value",
        }
    }
}

/// Where a rule puts its value in a replay.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    Cookie,
    #[default]
    Header,
    /// A query, form or JSON parameter the request already has.
    Parameter,
    /// Every occurrence of a text in the URL and body.
    Placeholder,
}

impl Place {
    pub const ALL: [Place; 4] = [
        Place::Cookie,
        Place::Header,
        Place::Parameter,
        Place::Placeholder,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Place::Cookie => "Cookie",
            Place::Header => "Header",
            Place::Parameter => "Parameter",
            Place::Placeholder => "Placeholder",
        }
    }
}

/// One extraction rule. It holds no value.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ValueRule {
    pub name: String,
    pub from: Source,
    /// The header, cookie or field name, the expression or the pointer;
    /// empty means the rule's name. For a fixed value, the value.
    pub expr: String,
    pub into: Place,
    /// The cookie, header or parameter name, or the placeholder's text.
    /// Empty means the rule's name.
    pub field: String,
    /// What is put there, `{value}` standing for the value ("Bearer
    /// {value}"). Empty means the value alone.
    pub format: String,
}

impl ValueRule {
    fn expr(&self) -> &str {
        if self.expr.is_empty() {
            &self.name
        } else {
            &self.expr
        }
    }

    /// The name or text the value goes to.
    pub fn field(&self) -> &str {
        if self.field.is_empty() {
            &self.name
        } else {
            &self.field
        }
    }

    /// Whether it reads its value from the answers.
    pub(super) fn reads(&self) -> bool {
        self.from != Source::Fixed
    }

    /// A fixed value whose parameter's name says that it is a credential. It
    /// is not saved in the project and is taken out of kept messages.
    pub(super) fn is_secret(&self) -> bool {
        !self.reads() && names_secret(self.field())
    }

    /// The fixed value as it is put into the request.
    fn fixed(&self) -> Option<String> {
        (!self.reads()).then(|| match self.format.as_str() {
            "" => self.expr.clone(),
            format => format.replace(HOLE, &self.expr),
        })
    }

    /// Why the rule cannot be used, if it cannot.
    pub(super) fn problem(&self) -> Option<String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Some("a rule needs a name".into());
        }
        let bad = |why: &str| Some(format!("rule {name}: {why}"));
        match self.from {
            Source::Header if !header_name_is_valid(self.expr()) => {
                return bad("that is not a header name");
            }
            Source::Regex => {
                if self.expr.is_empty() {
                    return bad("enter a regular expression");
                }
                match regex::Regex::new(&self.expr) {
                    Ok(re) if re.captures_len() == 2 => {}
                    Ok(_) => return bad("the expression needs exactly one group"),
                    Err(_) => return bad("the expression does not compile"),
                }
            }
            Source::Fixed if !matches!(self.into, Place::Parameter | Place::Placeholder) => {
                return bad(
                    "a fixed value goes into a parameter or a placeholder; the identity has fields of its own for cookies and headers",
                );
            }
            Source::Fixed if self.expr.chars().any(char::is_control) => {
                return bad("the value holds a control character");
            }
            Source::Json if !self.expr.starts_with('/') => {
                return bad("a JSON pointer starts with /");
            }
            _ => {}
        }
        if self.into == Place::Header && !header_name_is_valid(self.field()) {
            return bad("that is not a header name");
        }
        if self.field().contains(['\r', '\n']) {
            return bad("the field holds a line break");
        }
        if self.format.contains(['\r', '\n'])
            || (!self.format.is_empty() && !self.format.contains(HOLE))
        {
            return bad("the format needs {value} and no line break");
        }
        None
    }

    /// The value in a response. `jar` holds the cookies the answers have set.
    fn read(&self, plain: &[u8], jar: &CookieJar) -> Option<String> {
        let value = match self.from {
            Source::Header => util::get_header(&util::parse_http(plain).headers, self.expr()),
            Source::Cookie => jar
                .cookies
                .iter()
                .rev()
                .find(|c| c.name == self.expr())
                .map(|c| c.value.clone()),
            Source::Regex | Source::Json | Source::Field => self.read_body(plain),
            Source::Fixed => None,
        }?;
        (!value.is_empty() && value.len() <= MAX_VALUE && !value.chars().any(char::is_control))
            .then_some(value)
    }

    /// The value in the body of a response, for the sources that read one.
    fn read_body(&self, plain: &[u8]) -> Option<String> {
        match self.from {
            Source::Regex => {
                let item = ExtractItem {
                    regex: Some(self.expr.clone()),
                    case_sensitive: true,
                    exclude_headers: true,
                    ..ExtractItem::default()
                };
                crate::intruder_run::extract_value(&item, plain, MAX_VALUE)
            }
            Source::Json => {
                let head = util::parse_http(plain).head_len.min(plain.len());
                let body: Value = serde_json::from_slice(&plain[head..]).ok()?;
                match body.pointer(&self.expr)? {
                    Value::String(s) => Some(s.clone()),
                    v @ (Value::Number(_) | Value::Bool(_)) => Some(v.to_string()),
                    _ => None,
                }
            }
            Source::Field => macros::extract_value(plain, self.expr()),
            Source::Header | Source::Cookie | Source::Fixed => None,
        }
    }

    /// `request` with `value` where this rule puts it.
    fn place(&self, request: &[u8], value: &str) -> Vec<u8> {
        let value = if self.format.is_empty() {
            value.to_string()
        } else {
            self.format.replace(HOLE, value)
        };
        match self.into {
            Place::Cookie if !value.contains(';') => {
                crate::net::set_request_cookie(request, self.field(), &value)
            }
            Place::Cookie => request.to_vec(),
            Place::Header => util::replace_or_add_header(request, self.field(), &value),
            Place::Parameter => macros::substitute_param(request, self.field(), &value),
            Place::Placeholder => fill(request, self.field(), &value),
        }
    }
}

/// `request` with what `identity` takes out of it and sets by itself, and
/// the names of its fixed credentials the request has no place for.
pub(super) fn shaped(identity: &Identity, request: Vec<u8>) -> (Vec<u8>, Vec<String>) {
    let mut fixed = identity.rules.iter().filter(|r| !r.reads()).peekable();
    if fixed.peek().is_none() && identity.remove_params.is_empty() {
        return (request, Vec::new());
    }
    // A chunked body is put in one piece, so that it can be looked into.
    let request = webprobe_codec::plain_body::plain_body(&request);
    let mut out = params::remove(&request, &identity.remove_params);
    let mut unplaced = Vec::new();
    for rule in fixed {
        let put = |value: &str| match rule.into {
            Place::Placeholder => fill(&out, rule.field(), value),
            _ => params::set(&out, rule.field(), value),
        };
        let value = rule.fixed().unwrap_or_default();
        let with = put(&value);
        // The same request can also have had this very value.
        if rule.is_secret() && with == out && put(&format!("{value}0")) == out {
            unplaced.push(rule.name.clone());
        }
        out = with;
    }
    (out, unplaced)
}

/// `json` as it stands between the quotes of a JSON string.
fn json_escaped(value: &str) -> String {
    let quoted = Value::from(value).to_string();
    quoted[1..quoted.len() - 1].to_string()
}

fn replace_bytes(hay: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut rest = hay;
    while let Some(at) = util::find_sub(rest, needle) {
        out.extend_from_slice(&rest[..at]);
        out.extend_from_slice(with);
        rest = &rest[at + needle.len()..];
    }
    out.extend_from_slice(rest);
    out
}

/// `request` with the text `mark` replaced in its request line and body,
/// encoded for where it lands. The headers are left alone.
fn fill(request: &[u8], mark: &str, value: &str) -> Vec<u8> {
    if mark.is_empty() {
        return request.to_vec();
    }
    let parts = util::parse_http(request);
    let head_len = parts.head_len.min(request.len());
    let (head, body) = request.split_at(head_len);
    let line_end = head
        .iter()
        .position(|b| *b == b'\n')
        .map_or(head.len(), |i| i + 1);
    let kind = util::get_header(&parts.headers, "Content-Type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let in_body = if kind.contains("json") {
        json_escaped(value)
    } else if kind.contains("x-www-form-urlencoded") {
        macros::url_encode(value)
    } else {
        value.to_string()
    };
    let new_body = replace_bytes(body, mark.as_bytes(), in_body.as_bytes());
    let mut out = replace_bytes(
        &head[..line_end],
        mark.as_bytes(),
        macros::url_encode(value).as_bytes(),
    );
    out.extend_from_slice(&head[line_end..]);
    let changed = new_body != body;
    out.extend_from_slice(&new_body);
    if changed && util::get_header(&parts.headers, "Content-Length").is_some() {
        out = util::replace_or_add_header(&out, "Content-Length", &new_body.len().to_string());
    }
    out
}

/// A response with its body as the server meant it, so that a rule reads
/// text and not a compressed or chunked stream.
fn plain(response: &[u8]) -> Vec<u8> {
    let parts = util::parse_http(response);
    if util::get_header(&parts.headers, "Content-Encoding").is_none()
        && util::get_header(&parts.headers, "Transfer-Encoding").is_none()
    {
        return response.to_vec();
    }
    let body = decoded_body(response);
    let head = util::remove_header(response, "Content-Encoding");
    let head = util::remove_header(&head, "Transfer-Encoding");
    let head = util::replace_or_add_header(&head, "Content-Length", &body.len().to_string());
    let mut out = head[..util::parse_http(&head).head_len.min(head.len())].to_vec();
    out.extend_from_slice(&body);
    out
}

/// A response with every value the rules would read from its body blanked, so
/// that two answers that differ only in their tokens compare as the same.
pub(super) fn masked(response: &[u8], identities: &[Identity]) -> Vec<u8> {
    let mut rules = identities.iter().flat_map(|i| &i.rules).peekable();
    if rules.peek().is_none() {
        return response.to_vec();
    }
    let mut out = plain(response);
    for rule in rules {
        if let Some(value) = rule.read_body(&out).filter(|v| v.len() >= MIN_SECRET) {
            out = replace_bytes(&out, value.as_bytes(), REDACTED.as_bytes());
        }
    }
    out
}

/// What one identity has taken from the application in this run.
#[derive(Default)]
pub(super) struct Session {
    pub(super) jar: CookieJar,
    values: BTreeMap<String, String>,
    /// Every value ever held, kept after a new login for the scrubbing.
    seen: BTreeSet<String>,
    pub(super) logged_in: bool,
    /// Why there is no session; the login is not tried again.
    pub(super) failed: Option<String>,
    /// The last new login did not help: the refusal is not an expiry.
    pub(super) vain: bool,
}

impl Session {
    /// Forget the old session before logging in again.
    pub(super) fn reset(&mut self) {
        self.jar = CookieJar::default();
        self.values.clear();
        self.logged_in = false;
    }

    /// Take the rules' values from a response; the jar already has its
    /// cookies.
    pub(super) fn learn(&mut self, rules: &[ValueRule], response: &[u8]) {
        let text = plain(response);
        for rule in rules {
            if let Some(value) = rule.read(&text, &self.jar) {
                self.seen.insert(value.clone());
                self.values.insert(rule.name.clone(), value);
            }
        }
    }

    /// Remember the identity's own secrets for the scrubbing.
    pub(super) fn note_secrets(&mut self, identity: &Identity) {
        let secrets = identity.rules.iter().filter(|r| r.is_secret());
        self.seen.extend(secrets.map(|r| r.expr.clone()));
        let replaced = identity.replace.iter().flat_map(|r| r.secrets());
        self.seen.extend(replaced);
    }

    pub(super) fn note_cookies(&mut self) {
        self.seen
            .extend(self.jar.cookies.iter().map(|c| c.value.clone()));
    }

    /// `request` with this session's cookies and values.
    pub(super) fn apply(
        &self,
        rules: &[ValueRule],
        request: &[u8],
        host: &str,
        https: bool,
    ) -> Vec<u8> {
        let mut out = self.jar.apply(request, host, https, util::now_secs());
        for rule in rules {
            if let Some(value) = self.values.get(&rule.name) {
                out = rule.place(&out, value);
            }
        }
        out
    }

    /// The first rule that has found nothing yet.
    pub(super) fn missing<'a>(&self, rules: &'a [ValueRule]) -> Option<&'a str> {
        rules
            .iter()
            .find(|r| r.reads() && !self.values.contains_key(&r.name))
            .map(|r| r.name.as_str())
    }
}

/// The sessions of a run, by identity name.
#[derive(Default)]
pub(super) struct Sessions {
    /// The identities revision they were made for.
    pub(super) revision: u64,
    pub(super) by_name: BTreeMap<String, Session>,
}

impl Sessions {
    /// `message` with every value of every session replaced, also as a URL
    /// or a JSON string writes it.
    pub(super) fn scrub(&self, message: &[u8]) -> Vec<u8> {
        let mut forms = BTreeSet::new();
        for value in self.by_name.values().flat_map(|s| &s.seen) {
            if value.len() >= MIN_SECRET && value != REDACTED {
                forms.insert(value.clone());
                forms.insert(macros::url_encode(value));
                forms.insert(json_escaped(value));
            }
        }
        if forms.is_empty() || message.is_empty() {
            return message.to_vec();
        }
        // A packed body could carry a value past the replacement.
        let mut out = if message.starts_with(b"HTTP/") {
            plain(message)
        } else {
            message.to_vec()
        };
        // Longest first, so that no part of a longer value is left.
        let mut forms: Vec<String> = forms.into_iter().collect();
        forms.sort_by_key(|f| std::cmp::Reverse(f.len()));
        for form in forms {
            out = replace_bytes(&out, form.as_bytes(), REDACTED.as_bytes());
        }
        out
    }
}

/// Whether `response` says this identity's session is over.
pub(super) fn expired(identity: &Identity, response: &[u8]) -> bool {
    let sign = identity.expired_if.trim();
    if sign.is_empty() {
        super::message::status(response) == 401
    } else {
        String::from_utf8_lossy(&plain(response))
            .to_ascii_lowercase()
            .contains(&sign.to_ascii_lowercase())
    }
}

/// The login request to run for `identity`: the one typed or kept, else the
/// one in the environment variable it names. `None` when it has no login.
pub(super) fn login_script(
    identity: &Identity,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<String>, AuthzError> {
    let refused = |why: String| AuthzError::Identity(format!("{}: {why}", identity.name));
    let typed = identity.login.trim();
    if !typed.is_empty() && !typed.contains(REDACTED) {
        return Ok(Some(identity.login.clone()));
    }
    let var = identity.login_env.trim();
    if !var.is_empty() {
        return match env(var).filter(|v| !v.trim().is_empty()) {
            Some(script) => Ok(Some(script)),
            None => Err(refused(format!(
                "the environment variable {var} is not set"
            ))),
        };
    }
    if typed.is_empty() {
        Ok(None)
    } else {
        Err(refused(
            "enter its login request again (the project keeps it without credentials)".into(),
        ))
    }
}

/// The requests of a login script made ready to send as `identity`: the
/// recorded sender's cookies are taken off, the identity's own cookies and
/// headers put on, and the length of a body is set.
pub(super) fn login_steps(identity: &Identity, script: &str) -> Vec<macros::Step> {
    let mut steps = macros::parse(script);
    for step in &mut steps {
        let mut request = util::remove_header(&util::origin_form(&step.request), "Cookie");
        if !identity.cookies.trim().is_empty() {
            request = util::replace_or_add_header(&request, "Cookie", identity.cookies.trim());
        }
        for h in &identity.headers {
            if util::get_header(&util::parse_http(&request).headers, &h.name).is_none() {
                request = util::replace_or_add_header(&request, &h.name, h.value.trim());
            }
        }
        let parts = util::parse_http(&request);
        let length = request.len() - parts.head_len.min(request.len());
        if length > 0 && util::get_header(&parts.headers, "Transfer-Encoding").is_none() {
            request = util::replace_or_add_header(&request, "Content-Length", &length.to_string());
        }
        step.request = request;
    }
    steps
}

/// Headers of a login request that hold no credential.
const PLAIN_HEADERS: [&str; 7] = [
    "host",
    "content-type",
    "content-length",
    "accept",
    "accept-language",
    "user-agent",
    "connection",
];

fn blank_pairs(pairs: &str) -> String {
    pairs
        .split('&')
        .map(|p| match p.split_once('=') {
            Some((name, _)) => format!("{name}={REDACTED}"),
            None if p.is_empty() => String::new(),
            None => REDACTED.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn blank_json(value: &mut Value) {
    match value {
        Value::Object(map) => map.values_mut().for_each(blank_json),
        Value::Array(list) => list.iter_mut().for_each(blank_json),
        Value::Null => {}
        _ => *value = Value::from(REDACTED),
    }
}

/// One login request with everything that could be a credential replaced:
/// query and body values, and every header but a few that never hold one.
pub(super) fn redacted_login_request(request: &[u8]) -> Vec<u8> {
    let parts = util::parse_http(request);
    let head_len = parts.head_len.min(request.len());
    let mut named: BTreeSet<String> = parts
        .headers
        .iter()
        .map(|(name, _)| name.to_ascii_lowercase())
        .collect();
    named.retain(|n| !PLAIN_HEADERS.contains(&n.as_str()));
    let kind = util::get_header(&parts.headers, "Content-Type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut head = redacted(&request[..head_len], &named);
    let line_end = head
        .iter()
        .position(|b| *b == b'\n')
        .map_or(head.len(), |i| i + 1);
    let line = String::from_utf8_lossy(&head[..line_end]).into_owned();
    let mut words = line.split_whitespace();
    if let (Some(method), Some(target), Some(version)) = (words.next(), words.next(), words.next())
        && let Some((path, query)) = target.split_once('?')
    {
        let new = format!("{method} {path}?{} {version}\r\n", blank_pairs(query));
        head.splice(..line_end, new.into_bytes());
    }
    let body = String::from_utf8_lossy(&request[head_len..]);
    let body = body.trim_end_matches(['\r', '\n']);
    if !body.is_empty() {
        let blanked = if kind.contains("x-www-form-urlencoded") {
            blank_pairs(body)
        } else if let Ok(mut json) = serde_json::from_str::<Value>(body)
            && (json.is_object() || json.is_array())
        {
            blank_json(&mut json);
            json.to_string()
        } else {
            REDACTED.to_string()
        };
        head.extend_from_slice(blanked.as_bytes());
    }
    head
}

/// What the Logger shows of a login's answer: its status line only.
pub(super) fn redacted_answer(response: &[u8]) -> Vec<u8> {
    let line = response.split(|b| *b == b'\n').next().unwrap_or_default();
    let mut out = line.strip_suffix(b"\r").unwrap_or(line).to_vec();
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(REDACTED.as_bytes());
    out
}

/// A login script as a project file keeps it unless told to keep the
/// credentials: the requests' shape, with nothing that signs anyone in.
pub(super) fn redacted_login(script: &str) -> String {
    let mut steps = macros::parse(script);
    for step in &mut steps {
        step.request = redacted_login_request(&step.request);
        for (_, value) in &mut step.preset {
            *value = REDACTED.to_string();
        }
    }
    macros::to_text(&steps)
}
