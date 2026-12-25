//! The Logger's filter expressions, highlight rules and regex columns
//! (NX-14): what Logger++ does, without Java.
//!
//! An expression compares a field of one Logger row with a value and joins
//! comparisons with AND, OR, NOT and parentheses (NOT binds tightest, then
//! AND, then OR):
//!
//! ```text
//! method == "POST" AND status >= 400
//! host contains "api" OR NOT (path matches /\.(css|js)$/i)
//! request.header.authorization contains "Bearer" AND response.body contains "admin"
//! ```
//!
//! Fields are `tool`, `method`, `host`, `path`, `url`, `status`, `length` (of
//! the response), `mime`, `time` (Unix seconds, or a UTC date such as
//! "2026-12-22 10:00:00"), `request.body`, `response.body`,
//! `request.header.NAME` and `response.header.NAME`. Operators are `==`,
//! `!=`, `<`, `>`, `<=`, `>=`, `contains` and `matches /regex/`. `==`, `!=`
//! and `contains` ignore case; a regex does not unless it ends in `i`. A
//! header or message a row does not have equals nothing and contains
//! nothing, so only `!=` (and NOT) is true of it.
//!
//! Text is compiled once into a [`Compiled`] and evaluated per row.

use std::borrow::Cow;
use std::cell::OnceCell;

use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use webprobe_support::logger::LogEntry;
use webprobe_support::util::find_head_end;

/// How deep parentheses and NOT may nest, so that no text can overflow the
/// parser's stack.
const MAX_DEPTH: usize = 64;
/// The longest value a regex column shows.
const CELL_CHARS: usize = 200;

/// A rule that colours the rows its expression is true for.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighlightRule {
    pub expression: String,
    /// Index into the nine highlight colours.
    pub colour: u8,
}

/// An extra column: a regex capture group taken from one field.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegexColumn {
    pub name: String,
    pub field: String,
    pub pattern: String,
}

/// The Logger settings a project stores: the filter expression, the
/// highlight rules (first match wins) and the extra columns.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoggerRules {
    #[serde(default)]
    pub expression: String,
    #[serde(default)]
    pub highlights: Vec<HighlightRule>,
    #[serde(default)]
    pub columns: Vec<RegexColumn>,
}

impl LoggerRules {
    pub fn is_empty(&self) -> bool {
        self.expression.is_empty() && self.highlights.is_empty() && self.columns.is_empty()
    }
}

/// Why an expression was not understood: where, and what was expected.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("at character {position}: expected {expected}, found {found}")]
pub struct ExprError {
    /// 1-based, in characters.
    pub position: usize,
    pub expected: String,
    pub found: String,
}

fn error(position: usize, expected: &str, found: impl Into<String>) -> ExprError {
    ExprError {
        position,
        expected: expected.to_string(),
        found: found.into(),
    }
}

/// One part of a row an expression or a column reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Field {
    Tool,
    Method,
    Host,
    Path,
    Url,
    Status,
    Length,
    Mime,
    Time,
    RequestHeader(String),
    ResponseHeader(String),
    RequestBody,
    ResponseBody,
}

const FIELDS: &str = "a field (tool, method, host, path, url, status, length, mime, time, \
                      request.body, response.body, request.header.NAME or response.header.NAME)";

impl Field {
    pub fn parse(name: &str) -> Option<Field> {
        let lower = name.to_ascii_lowercase();
        Some(match lower.as_str() {
            "tool" => Field::Tool,
            "method" => Field::Method,
            "host" => Field::Host,
            "path" => Field::Path,
            "url" => Field::Url,
            "status" => Field::Status,
            "length" => Field::Length,
            "mime" => Field::Mime,
            "time" => Field::Time,
            "request.body" => Field::RequestBody,
            "response.body" => Field::ResponseBody,
            _ => {
                if let Some(h) = lower.strip_prefix("request.header.") {
                    Field::RequestHeader(Some(h).filter(|h| !h.is_empty())?.to_string())
                } else {
                    let h = lower.strip_prefix("response.header.")?;
                    Field::ResponseHeader(Some(h).filter(|h| !h.is_empty())?.to_string())
                }
            }
        })
    }

    fn is_number(&self) -> bool {
        matches!(self, Field::Status | Field::Length | Field::Time)
    }

    fn is_header(&self) -> bool {
        matches!(self, Field::RequestHeader(_) | Field::ResponseHeader(_))
    }

    /// Reading it needs the history item a proxied row mirrors.
    fn needs_history(&self) -> bool {
        self.is_header() || matches!(self, Field::Url | Field::RequestBody | Field::ResponseBody)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    Str(String),
    Number(u64),
    Regex(String, String),
    Op(Op),
    And,
    Or,
    Not,
    Open,
    Close,
    End,
}

impl Token {
    fn describe(&self) -> String {
        match self {
            Token::Word(w) => format!("\"{w}\""),
            Token::Str(_) => "a string".into(),
            Token::Number(n) => format!("the number {n}"),
            Token::Regex(..) => "a regular expression".into(),
            Token::Op(_) => "an operator".into(),
            Token::And => "AND".into(),
            Token::Or => "OR".into(),
            Token::Not => "NOT".into(),
            Token::Open => "\"(\"".into(),
            Token::Close => "\")\"".into(),
            Token::End => "the end of the expression".into(),
        }
    }
}

/// The tokens of `text`, each with its 1-based character position; the last
/// one is [`Token::End`].
fn tokens(text: &str) -> Result<Vec<(usize, Token)>, ExprError> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        let at = i + 1;
        i += 1;
        let token = match c {
            c if c.is_whitespace() => continue,
            '(' => Token::Open,
            ')' => Token::Close,
            '=' | '!' | '<' | '>' => {
                let pair = next == Some('=');
                if pair {
                    i += 1;
                }
                match (c, pair) {
                    ('=', true) => Token::Op(Op::Eq),
                    ('!', true) => Token::Op(Op::Ne),
                    ('!', false) => Token::Not,
                    ('<', true) => Token::Op(Op::Le),
                    ('<', false) => Token::Op(Op::Lt),
                    ('>', true) => Token::Op(Op::Ge),
                    ('>', false) => Token::Op(Op::Gt),
                    _ => return Err(error(at, "==", "a single =")),
                }
            }
            '&' | '|' => {
                if next != Some(c) {
                    let want = if c == '&' { "&&" } else { "||" };
                    return Err(error(at, want, format!("a single {c}")));
                }
                i += 1;
                if c == '&' { Token::And } else { Token::Or }
            }
            '"' | '\'' => {
                let mut s = String::new();
                loop {
                    let Some(&d) = chars.get(i) else {
                        return Err(error(at, "a closing quote", "the end of the expression"));
                    };
                    i += 1;
                    if d == c {
                        break;
                    }
                    if d != '\\' {
                        s.push(d);
                        continue;
                    }
                    match chars.get(i) {
                        Some('n') => s.push('\n'),
                        Some('r') => s.push('\r'),
                        Some('t') => s.push('\t'),
                        Some(&e @ ('"' | '\'' | '\\')) => s.push(e),
                        _ => {
                            s.push('\\');
                            continue;
                        }
                    }
                    i += 1;
                }
                Token::Str(s)
            }
            '/' => {
                let mut pattern = String::new();
                loop {
                    let Some(&d) = chars.get(i) else {
                        return Err(error(at, "a closing /", "the end of the expression"));
                    };
                    i += 1;
                    match d {
                        '/' => break,
                        '\\' => {
                            match chars.get(i) {
                                Some('/') => pattern.push('/'),
                                Some(&e) => {
                                    pattern.push('\\');
                                    pattern.push(e);
                                }
                                None => continue,
                            }
                            i += 1;
                        }
                        d => pattern.push(d),
                    }
                }
                let mut flags = String::new();
                while let Some(&f) = chars.get(i).filter(|f| f.is_ascii_alphabetic()) {
                    flags.push(f);
                    i += 1;
                }
                Token::Regex(pattern, flags)
            }
            c if c.is_alphanumeric() || c == '_' => {
                let mut word = String::from(c);
                while let Some(&d) = chars
                    .get(i)
                    .filter(|d| d.is_alphanumeric() || matches!(**d, '_' | '-' | '.'))
                {
                    word.push(d);
                    i += 1;
                }
                match word.to_ascii_lowercase().as_str() {
                    "and" => Token::And,
                    "or" => Token::Or,
                    "not" => Token::Not,
                    _ if word.bytes().all(|b| b.is_ascii_digit()) => match word.parse() {
                        Ok(n) => Token::Number(n),
                        Err(_) => return Err(error(at, "a smaller number", word)),
                    },
                    _ => Token::Word(word),
                }
            }
            other => {
                return Err(error(
                    at,
                    "a field, an operator or a value",
                    format!("\"{other}\""),
                ));
            }
        };
        out.push((at, token));
    }
    out.push((chars.len() + 1, Token::End));
    Ok(out)
}

#[derive(Debug)]
enum Test {
    /// `negate` is `!=`: true when no value of the field matches.
    Text {
        negate: bool,
        regex: Regex,
    },
    Number {
        op: Op,
        value: u64,
    },
}

/// A parsed expression.
#[derive(Debug)]
pub struct Expr(Node);

#[derive(Debug)]
enum Node {
    Or(Vec<Node>),
    And(Vec<Node>),
    Not(Box<Node>),
    Compare(Field, Test),
}

struct Parser {
    tokens: Vec<(usize, Token)>,
    at: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> &(usize, Token) {
        &self.tokens[self.at.min(self.tokens.len() - 1)]
    }

    fn take(&mut self) -> (usize, Token) {
        let t = self.peek().clone();
        self.at += 1;
        t
    }

    fn eat(&mut self, token: &Token) -> bool {
        let found = &self.peek().1 == token;
        if found {
            self.at += 1;
        }
        found
    }

    fn or(&mut self) -> Result<Node, ExprError> {
        let mut parts = vec![self.and()?];
        while self.eat(&Token::Or) {
            parts.push(self.and()?);
        }
        Ok(if parts.len() == 1 {
            parts.remove(0)
        } else {
            Node::Or(parts)
        })
    }

    fn and(&mut self) -> Result<Node, ExprError> {
        let mut parts = vec![self.unary()?];
        while self.eat(&Token::And) {
            parts.push(self.unary()?);
        }
        Ok(if parts.len() == 1 {
            parts.remove(0)
        } else {
            Node::And(parts)
        })
    }

    fn unary(&mut self) -> Result<Node, ExprError> {
        let (position, token) = self.take();
        match token {
            Token::Not | Token::Open => {
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    return Err(error(position, "less nesting", token.describe()));
                }
                let node = if token == Token::Not {
                    Node::Not(Box::new(self.unary()?))
                } else {
                    let inner = self.or()?;
                    let (position, next) = self.take();
                    if next != Token::Close {
                        return Err(error(position, "AND, OR or \")\"", next.describe()));
                    }
                    inner
                };
                self.depth -= 1;
                Ok(node)
            }
            Token::Word(name) => {
                let Some(field) = Field::parse(&name) else {
                    return Err(error(position, FIELDS, format!("\"{name}\"")));
                };
                let test = self.test(&field)?;
                Ok(Node::Compare(field, test))
            }
            other => Err(error(position, FIELDS, other.describe())),
        }
    }

    fn test(&mut self, field: &Field) -> Result<Test, ExprError> {
        const OPERATORS: &str = "an operator (==, !=, <, >, <=, >=, contains or matches)";
        let (position, token) = self.take();
        match token {
            Token::Op(op) => {
                let (at, value) = self.take();
                let ordered = !matches!(op, Op::Eq | Op::Ne);
                if field.is_number() || (ordered && field.is_header()) {
                    let number = match &value {
                        Token::Number(n) => Some(*n),
                        Token::Str(s) if *field == Field::Time => parse_utc(s),
                        Token::Str(s) => s.trim().parse().ok(),
                        _ => None,
                    };
                    let expected = if *field == Field::Time {
                        "Unix seconds or a \"YYYY-MM-DD HH:MM:SS\" date"
                    } else {
                        "a number"
                    };
                    let value = number.ok_or_else(|| error(at, expected, value.describe()))?;
                    return Ok(Test::Number { op, value });
                }
                if ordered {
                    return Err(error(
                        position,
                        "==, !=, contains or matches (<, >, <= and >= compare numbers)",
                        "a comparison of text",
                    ));
                }
                let text = self.text_value(at, value)?;
                let exact = format!(r"\A(?:{})\z", regex::escape(&text));
                Ok(Test::Text {
                    negate: op == Op::Ne,
                    regex: build(&exact, true, at)?,
                })
            }
            Token::Word(w) if w.eq_ignore_ascii_case("contains") => {
                let (at, value) = self.take();
                let text = self.text_value(at, value)?;
                Ok(Test::Text {
                    negate: false,
                    regex: build(&regex::escape(&text), true, at)?,
                })
            }
            Token::Word(w) if w.eq_ignore_ascii_case("matches") => {
                let (at, value) = self.take();
                let (pattern, insensitive) = match value {
                    Token::Regex(p, flags) => match flags.as_str() {
                        "" => (p, false),
                        "i" => (p, true),
                        other => return Err(error(at, "no flag or the flag i", other)),
                    },
                    Token::Str(p) => (p, false),
                    other => return Err(error(at, "a /regex/", other.describe())),
                };
                Ok(Test::Text {
                    negate: false,
                    regex: build(&pattern, insensitive, at)?,
                })
            }
            other => Err(error(position, OPERATORS, other.describe())),
        }
    }

    fn text_value(&self, position: usize, value: Token) -> Result<String, ExprError> {
        match value {
            Token::Str(s) => Ok(s),
            Token::Number(n) => Ok(n.to_string()),
            other => Err(error(
                position,
                "a \"string\" or a number",
                other.describe(),
            )),
        }
    }
}

fn build(pattern: &str, insensitive: bool, position: usize) -> Result<Regex, ExprError> {
    RegexBuilder::new(pattern)
        .case_insensitive(insensitive)
        .build()
        .map_err(|e| {
            let text = e.to_string();
            let why = text.lines().last().unwrap_or_default().trim().to_string();
            error(position, "a valid regular expression", why)
        })
}

impl Expr {
    /// Parse `text`, compiling its regexes.
    pub fn parse(text: &str) -> Result<Expr, ExprError> {
        let mut parser = Parser {
            tokens: tokens(text)?,
            at: 0,
            depth: 0,
        };
        let node = parser.or()?;
        let (position, rest) = parser.take();
        if rest != Token::End {
            return Err(error(position, "AND or OR", rest.describe()));
        }
        Ok(Expr(node))
    }

    pub fn matches(&self, row: &Exchange) -> bool {
        self.0.matches(row)
    }

    fn needs_history(&self) -> bool {
        self.0.needs_history()
    }
}

impl Node {
    fn matches(&self, row: &Exchange) -> bool {
        match self {
            Node::Or(parts) => parts.iter().any(|p| p.matches(row)),
            Node::And(parts) => parts.iter().all(|p| p.matches(row)),
            Node::Not(inner) => !inner.matches(row),
            Node::Compare(field, Test::Text { negate, regex }) => {
                row.values(field).iter().any(|v| regex.is_match(v)) != *negate
            }
            Node::Compare(field, Test::Number { op, value }) => {
                let numbers = row.numbers(field);
                let is = |test: fn(&u64, &u64) -> bool| numbers.iter().any(|n| test(n, value));
                match op {
                    Op::Eq => is(u64::eq),
                    Op::Ne => !is(u64::eq),
                    Op::Lt => is(u64::lt),
                    Op::Gt => is(u64::gt),
                    Op::Le => is(u64::le),
                    Op::Ge => is(u64::ge),
                }
            }
        }
    }

    fn needs_history(&self) -> bool {
        match self {
            Node::Or(parts) | Node::And(parts) => parts.iter().any(Node::needs_history),
            Node::Not(inner) => inner.needs_history(),
            Node::Compare(field, _) => field.needs_history(),
        }
    }
}

/// One Logger row with its messages, as expressions read it.
pub struct Exchange<'a> {
    entry: &'a LogEntry,
    https: bool,
    request: Option<&'a [u8]>,
    response: Option<&'a [u8]>,
    /// The decoded bodies, worked out on first use.
    bodies: [OnceCell<Vec<u8>>; 2],
}

/// The header lines of a message, without the first line.
fn headers(message: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let end = find_head_end(message).unwrap_or(message.len());
    message[..end]
        .split(|b| *b == b'\n')
        .skip(1)
        .filter_map(|line| {
            let colon = line.iter().position(|b| *b == b':')?;
            Some((line[..colon].trim_ascii(), line[colon + 1..].trim_ascii()))
        })
}

/// The value of `text` as the one value a field has.
fn one(text: &str) -> Vec<Cow<'static, [u8]>> {
    vec![Cow::Owned(text.as_bytes().to_vec())]
}

fn header<'a>(message: &'a [u8], name: &'a str) -> impl Iterator<Item = &'a [u8]> {
    headers(message)
        .filter(move |(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
        .map(|(_, v)| v)
}

/// The body as a reader sees it: chunking and content encoding removed.
fn decoded_body(message: &[u8]) -> Vec<u8> {
    let Some(end) = find_head_end(message) else {
        return Vec::new();
    };
    let mut body = Cow::Borrowed(&message[end..]);
    let chunked = header(message, "transfer-encoding").any(|v| {
        String::from_utf8_lossy(v)
            .to_ascii_lowercase()
            .contains("chunked")
    });
    if chunked && let Some((plain, _)) = webprobe_codec::codec::decode_chunked(&body) {
        body = Cow::Owned(plain);
    }
    if let Some(encoding) = header(message, "content-encoding").next() {
        let encoding = String::from_utf8_lossy(encoding);
        body = Cow::Owned(webprobe_codec::codec::decode_content(&body, &encoding));
    }
    body.into_owned()
}

impl<'a> Exchange<'a> {
    pub fn new(
        entry: &'a LogEntry,
        https: bool,
        request: Option<&'a [u8]>,
        response: Option<&'a [u8]>,
    ) -> Self {
        Exchange {
            entry,
            https,
            request,
            response,
            bodies: Default::default(),
        }
    }

    pub fn url(&self) -> String {
        let e = self.entry;
        if e.path.starts_with("http://") || e.path.starts_with("https://") {
            return e.path.clone();
        }
        let (scheme, usual) = if self.https {
            ("https", 443)
        } else {
            ("http", 80)
        };
        if e.port == 0 || e.port == usual {
            format!("{scheme}://{}{}", e.host, e.path)
        } else {
            format!("{scheme}://{}:{}{}", e.host, e.port, e.path)
        }
    }

    fn headers_named(message: Option<&'a [u8]>, name: &str) -> Vec<Cow<'a, [u8]>> {
        message
            .map(|m| {
                headers(m)
                    .filter(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
                    .map(|(_, v)| Cow::Borrowed(v))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn body(&self, message: Option<&[u8]>, slot: usize) -> Vec<Cow<'_, [u8]>> {
        message
            .map(|m| Cow::Borrowed(self.bodies[slot].get_or_init(|| decoded_body(m)).as_slice()))
            .into_iter()
            .collect()
    }

    /// The field's values: none when the row does not have it, several for
    /// a repeated header.
    fn values(&self, field: &Field) -> Vec<Cow<'_, [u8]>> {
        let e = self.entry;
        match field {
            Field::Tool => one(&e.tool),
            Field::Method => one(&e.method),
            Field::Host => one(&e.host),
            Field::Path => one(&e.path),
            Field::Url => one(&self.url()),
            Field::Mime => one(&e.mime),
            Field::Status if e.status.is_empty() => Vec::new(),
            Field::Status => one(&e.status),
            Field::Length => one(&e.resp_len.to_string()),
            Field::Time => one(&rfc3339(e.ts)),
            Field::RequestHeader(name) => Self::headers_named(self.request, name),
            Field::ResponseHeader(name) => Self::headers_named(self.response, name),
            Field::RequestBody => self.body(self.request, 0),
            Field::ResponseBody => self.body(self.response, 1),
        }
    }

    fn numbers(&self, field: &Field) -> Vec<u64> {
        let e = self.entry;
        match field {
            Field::Status => e.status.trim().parse().ok().into_iter().collect(),
            Field::Length => vec![e.resp_len as u64],
            Field::Time => vec![e.ts],
            other => self
                .values(other)
                .iter()
                .filter_map(|v| std::str::from_utf8(v).ok()?.trim().parse().ok())
                .collect(),
        }
    }
}

/// Days since 1970-01-01 of a Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Unix seconds as `2026-12-22T10:00:00Z`.
pub fn rfc3339(ts: u64) -> String {
    let z = (ts / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let secs = ts % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// A UTC date, `YYYY-MM-DD` with an optional `HH:MM[:SS]`, as Unix seconds.
pub(crate) fn parse_utc(text: &str) -> Option<u64> {
    let text = text.trim().trim_end_matches('Z');
    let (date, time) = text.split_once([' ', 'T']).unwrap_or((text, "00:00"));
    let numbers =
        |s: &str, sep: char| -> Option<Vec<i64>> { s.split(sep).map(|p| p.parse().ok()).collect() };
    let date = numbers(date, '-')?;
    let time = numbers(time, ':')?;
    let [year, month, day] = date[..] else {
        return None;
    };
    let (hour, minute, second) = match time[..] {
        [h, m] => (h, m, 0),
        [h, m, s] => (h, m, s),
        _ => return None,
    };
    let valid = (1970..=9999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && (0..24).contains(&hour)
        && (0..60).contains(&minute)
        && (0..60).contains(&second);
    let secs = valid
        .then(|| days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)?;
    u64::try_from(secs).ok()
}

/// What the rules say about one row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RowVerdict {
    /// The filter expression is true, or there is none.
    pub keep: bool,
    /// The colour of the first highlight rule that is true.
    pub colour: Option<u8>,
    /// One value per extra column, empty where the regex found nothing.
    pub cells: Vec<String>,
}

/// [`LoggerRules`] ready to evaluate. A part that does not parse is left out
/// and named in `errors`.
#[derive(Debug, Default)]
pub struct Compiled {
    filter: Option<Expr>,
    highlights: Vec<(Expr, u8)>,
    columns: Vec<Option<(Field, Regex)>>,
    pub errors: Vec<String>,
}

impl Compiled {
    pub fn new(rules: &LoggerRules) -> Compiled {
        let mut out = Compiled::default();
        if !rules.expression.trim().is_empty() {
            match Expr::parse(&rules.expression) {
                Ok(e) => out.filter = Some(e),
                Err(e) => out.errors.push(format!("Filter expression {e}")),
            }
        }
        for (i, rule) in rules.highlights.iter().enumerate() {
            match Expr::parse(&rule.expression) {
                Ok(e) => out.highlights.push((e, rule.colour)),
                Err(e) => out.errors.push(format!("Highlight rule {} {e}", i + 1)),
            }
        }
        for column in &rules.columns {
            let field = Field::parse(column.field.trim());
            let regex = build(&column.pattern, false, 1);
            let compiled = match (field, regex) {
                (Some(field), Ok(regex)) => Some((field, regex)),
                (None, _) => {
                    out.errors.push(format!(
                        "Column \"{}\": \"{}\" is not a field",
                        column.name, column.field
                    ));
                    None
                }
                (_, Err(e)) => {
                    out.errors.push(format!(
                        "Column \"{}\": expected {}, found {}",
                        column.name, e.expected, e.found
                    ));
                    None
                }
            };
            out.columns.push(compiled);
        }
        out
    }

    /// True when a row's scheme or messages are read, which for a proxied
    /// row means looking up its history item.
    pub fn needs_history(&self) -> bool {
        self.filter.as_ref().is_some_and(Expr::needs_history)
            || self.highlights.iter().any(|(e, _)| e.needs_history())
            || self
                .columns
                .iter()
                .flatten()
                .any(|(f, _)| f.needs_history())
    }

    /// The same for the filter expression alone. When this is false and
    /// [`Self::needs_history`] true, [`Self::keeps`] answers without the
    /// messages, which only the highlights and columns read.
    pub fn filter_needs_history(&self) -> bool {
        self.filter.as_ref().is_some_and(Expr::needs_history)
    }

    /// What the filter expression alone says: true when there is none.
    pub fn keeps(&self, row: &Exchange) -> bool {
        self.filter.as_ref().is_none_or(|f| f.matches(row))
    }

    pub fn evaluate(&self, row: &Exchange) -> RowVerdict {
        let keep = self.keeps(row);
        let colour = self
            .highlights
            .iter()
            .find(|(e, _)| e.matches(row))
            .map(|(_, colour)| *colour);
        let cells: Vec<String> = self
            .columns
            .iter()
            .map(|column| {
                let Some((field, regex)) = column else {
                    return String::new();
                };
                row.values(field)
                    .iter()
                    .find_map(|v| {
                        let found = regex.captures(v)?;
                        let group = found.get(1).or_else(|| found.get(0))?;
                        let text = String::from_utf8_lossy(group.as_bytes());
                        Some(text.chars().take(CELL_CHARS).collect::<String>())
                    })
                    .unwrap_or_default()
            })
            .collect();
        RowVerdict {
            keep,
            colour,
            cells,
        }
    }
}

#[cfg(test)]
mod tests;
