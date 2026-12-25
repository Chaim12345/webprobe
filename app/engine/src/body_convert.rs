//! Convert a request body between a URL-encoded form, JSON and XML, so the
//! same input can be tried against another parser. A conversion that would
//! lose something is refused with the reason, never done in part.
//!
//! The rules, which make each direction reversible:
//!
//! - A form names nested values `a[b]=1`; a repeated name is a list, and a
//!   list of one is written `a[]=1`.
//! - Values from a form or XML are JSON strings. JSON numbers and booleans
//!   keep their text.
//! - XML has one root element: an object with a single member that is not a
//!   list becomes that element, anything else goes inside `<root>`. A list is
//!   a repeated element.
//! - An XML attribute is a member whose name starts with `@`, written before
//!   the element's other members: `<a id="1"><b>x</b></a>` is
//!   `{"a":{"@id":"1","b":"x"}}`. The text of an element that has attributes
//!   is the member `#text`: `<a id="1">x</a>` is `{"a":{"@id":"1","#text":"x"}}`.
//! - A namespace prefix stays in the name (`soap:Body`), and a namespace
//!   declaration is an attribute like any other (`@xmlns:soap`, `@xmlns`).
//!   Nothing is resolved, so the same prefixes and declarations come back.
//!   A prefix that no element around it declares is refused, as an XML
//!   parser with namespaces would refuse it.

use std::collections::BTreeSet;

/// The deepest nesting converted.
const MAX_DEPTH: usize = 64;

/// The body formats converted between.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFormat {
    Form,
    Json,
    Xml,
}

impl BodyFormat {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "form" | "urlencoded" | "url-encoded" => Some(Self::Form),
            "json" => Some(Self::Json),
            "xml" => Some(Self::Xml),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Form => "URL-encoded form data",
            Self::Json => "JSON",
            Self::Xml => "XML",
        }
    }

    fn content_type(self) -> &'static str {
        match self {
            Self::Form => "application/x-www-form-urlencoded",
            Self::Json => "application/json",
            Self::Xml => "application/xml",
        }
    }
}

/// Why a body was left as it is.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConvertError {
    #[error("The request has no body to convert")]
    NoBody,
    #[error("The body cannot be converted: {0}")]
    Unsupported(String),
    #[error("The body is not valid {0}: {1}")]
    Invalid(&'static str, String),
    #[error("The body cannot be converted without loss: {0}")]
    Lossy(String),
}

fn lossy(why: impl Into<String>) -> ConvertError {
    ConvertError::Lossy(why.into())
}

/// A body's content, members in the order written.
#[derive(Clone, Debug)]
enum Node {
    Null,
    Bool(bool),
    /// The number as it was written.
    Number(String),
    Text(String),
    List(Vec<Node>),
    Object(Vec<(String, Node)>),
}

impl Node {
    fn scalar(&self) -> Option<&str> {
        match self {
            Self::Bool(b) => Some(if *b { "true" } else { "false" }),
            Self::Number(s) | Self::Text(s) => Some(s),
            Self::Null | Self::List(_) | Self::Object(_) => None,
        }
    }
}

// ------------------------------------------------------------------- JSON

struct Json<'a> {
    s: &'a str,
    at: usize,
}

/// Walks text already checked to be valid JSON, keeping the order of
/// members and the spelling of numbers.
impl Json<'_> {
    fn peek(&mut self) -> Option<u8> {
        let b = self.s.as_bytes();
        while b.get(self.at).is_some_and(u8::is_ascii_whitespace) {
            self.at += 1;
        }
        b.get(self.at).copied()
    }

    fn string(&mut self) -> Result<String, ConvertError> {
        let start = self.at;
        let b = self.s.as_bytes();
        let mut i = start + 1;
        while i < b.len() && b[i] != b'"' {
            i += if b[i] == b'\\' { 2 } else { 1 };
        }
        self.at = i + 1;
        let quoted = self.s.get(start..self.at).unwrap_or_default();
        serde_json::from_str(quoted).map_err(|e| ConvertError::Invalid("JSON", e.to_string()))
    }

    fn value(&mut self, depth: usize) -> Result<Node, ConvertError> {
        if depth > MAX_DEPTH {
            return Err(ConvertError::Unsupported("it is nested too deeply".into()));
        }
        match self.peek() {
            Some(b'{') => {
                self.at += 1;
                let mut members = Vec::new();
                let mut names = BTreeSet::new();
                while self.peek().is_some_and(|c| c != b'}') {
                    let name = self.string()?;
                    if !names.insert(name.clone()) {
                        return Err(lossy(format!("the key '{name}' appears twice")));
                    }
                    self.peek();
                    self.at += 1; // ':'
                    members.push((name, self.value(depth + 1)?));
                    if self.peek() == Some(b',') {
                        self.at += 1;
                    }
                }
                self.at += 1;
                Ok(Node::Object(members))
            }
            Some(b'[') => {
                self.at += 1;
                let mut items = Vec::new();
                while self.peek().is_some_and(|c| c != b']') {
                    items.push(self.value(depth + 1)?);
                    if self.peek() == Some(b',') {
                        self.at += 1;
                    }
                }
                self.at += 1;
                Ok(Node::List(items))
            }
            Some(b'"') => Ok(Node::Text(self.string()?)),
            _ => {
                let rest = &self.s[self.at.min(self.s.len())..];
                let end = rest
                    .find([',', ']', '}', ' ', '\t', '\r', '\n'])
                    .unwrap_or(rest.len());
                self.at += end;
                Ok(match &rest[..end] {
                    "null" => Node::Null,
                    "true" => Node::Bool(true),
                    "false" => Node::Bool(false),
                    n => Node::Number(n.to_string()),
                })
            }
        }
    }
}

fn parse_json(body: &str) -> Result<Vec<(String, Node)>, ConvertError> {
    serde_json::from_str::<serde::de::IgnoredAny>(body)
        .map_err(|e| ConvertError::Invalid("JSON", e.to_string()))?;
    match (Json { s: body, at: 0 }).value(0)? {
        Node::Object(members) => Ok(members),
        _ => Err(lossy("only a JSON object has names for its values")),
    }
}

fn json_string(s: &str) -> String {
    serde_json::Value::from(s).to_string()
}

fn write_json(node: &Node, out: &mut String) {
    match node {
        Node::Null => out.push_str("null"),
        Node::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Node::Number(n) => out.push_str(n),
        Node::Text(s) => out.push_str(&json_string(s)),
        Node::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(item, out);
            }
            out.push(']');
        }
        Node::Object(members) => {
            out.push('{');
            for (i, (name, value)) in members.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&json_string(name));
                out.push(':');
                write_json(value, out);
            }
            out.push('}');
        }
    }
}

// ------------------------------------------------------------------- form

fn form_decode(s: &str) -> Result<String, ConvertError> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |at: usize| b.get(at).and_then(|c| (*c as char).to_digit(16));
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => match (hex(i + 1), hex(i + 2)) {
                (Some(h), Some(l)) => {
                    out.push((h * 16 + l) as u8);
                    i += 2;
                }
                _ => return Err(ConvertError::Invalid("form data", "a bad % escape".into())),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).map_err(|_| lossy("a value is not UTF-8 text"))
}

/// `a[b][]` as the path `a`, `b` and "add to a list".
fn key_path(name: &str) -> Result<(Vec<String>, bool), ConvertError> {
    let bad = || {
        lossy(format!(
            "the name '{name}' is empty or has unmatched brackets"
        ))
    };
    let (first, mut rest) = name.split_at(name.find('[').unwrap_or(name.len()));
    if first.is_empty() || first.contains(']') {
        return Err(bad());
    }
    let mut path = vec![first.to_string()];
    let mut append = false;
    while !rest.is_empty() {
        let (segment, after) = rest
            .strip_prefix('[')
            .and_then(|r| r.split_once(']'))
            .ok_or_else(bad)?;
        if segment.contains('[') || append {
            return Err(bad());
        }
        if segment.is_empty() {
            append = true;
        } else {
            path.push(segment.to_string());
        }
        rest = after;
    }
    if path.len() > MAX_DEPTH {
        return Err(ConvertError::Unsupported("it is nested too deeply".into()));
    }
    Ok((path, append))
}

fn insert(
    members: &mut Vec<(String, Node)>,
    path: &[String],
    append: bool,
    value: String,
) -> Result<(), ConvertError> {
    let Some((key, rest)) = path.split_first() else {
        return Ok(());
    };
    let clash = || lossy(format!("'{key}' is used both as a value and as a group"));
    let found = members.iter().position(|(n, _)| n == key);
    if rest.is_empty() {
        let value = Node::Text(value);
        match found.map(|i| &mut members[i].1) {
            None => {
                let node = if append {
                    Node::List(vec![value])
                } else {
                    value
                };
                members.push((key.clone(), node));
            }
            Some(Node::List(items)) => items.push(value),
            Some(Node::Object(_)) => return Err(clash()),
            Some(one) => {
                let first = std::mem::replace(one, Node::Null);
                *one = Node::List(vec![first, value]);
            }
        }
        return Ok(());
    }
    let i = found.unwrap_or_else(|| {
        members.push((key.clone(), Node::Object(Vec::new())));
        members.len() - 1
    });
    match &mut members[i].1 {
        Node::Object(inner) => insert(inner, rest, append, value),
        _ => Err(clash()),
    }
}

fn parse_form(body: &str) -> Result<Vec<(String, Node)>, ConvertError> {
    let mut members = Vec::new();
    for piece in body.split('&').filter(|p| !p.is_empty()) {
        let (name, value) = piece
            .split_once('=')
            .ok_or_else(|| lossy(format!("'{piece}' has no '=' sign")))?;
        let (path, append) = key_path(&form_decode(name)?)?;
        insert(&mut members, &path, append, form_decode(value)?)?;
    }
    Ok(members)
}

fn form_encode(s: &str, out: &mut String) {
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
}

fn form_pair(name: &str, value: &str, out: &mut String) {
    if !out.is_empty() {
        out.push('&');
    }
    out.push_str(name);
    out.push('=');
    form_encode(value, out);
}

/// Write `node` under `name`, which is already encoded.
fn form_value(name: &str, node: &Node, out: &mut String) -> Result<(), ConvertError> {
    match node {
        Node::Null => Err(lossy("a form has no way to write null")),
        Node::Object(members) if members.is_empty() => {
            Err(lossy("a form has no way to write an empty object"))
        }
        Node::Object(members) => {
            for (key, value) in members {
                form_value(&format!("{name}[{}]", form_name(key)?), value, out)?;
            }
            Ok(())
        }
        Node::List(items) if items.is_empty() => {
            Err(lossy("a form has no way to write an empty list"))
        }
        Node::List(items) => {
            let name = if items.len() == 1 {
                format!("{name}[]")
            } else {
                name.to_string()
            };
            for item in items {
                let text = item
                    .scalar()
                    .ok_or_else(|| lossy("a form cannot hold a list of lists, objects or nulls"))?;
                form_pair(&name, text, out);
            }
            Ok(())
        }
        Node::Bool(_) | Node::Number(_) | Node::Text(_) => {
            form_pair(name, node.scalar().unwrap_or_default(), out);
            Ok(())
        }
    }
}

fn form_name(key: &str) -> Result<String, ConvertError> {
    if key.is_empty() || key.contains(['[', ']']) {
        return Err(lossy(format!(
            "the key '{key}' is empty or has brackets, which a form reads as nesting"
        )));
    }
    let mut out = String::new();
    form_encode(key, &mut out);
    Ok(out)
}

fn write_form(members: &[(String, Node)]) -> Result<String, ConvertError> {
    let mut out = String::new();
    for (key, value) in members {
        form_value(&form_name(key)?, value, &mut out)?;
    }
    Ok(out)
}

// -------------------------------------------------------------------- XML

fn xml_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_alphabetic() || c == '_')
        && chars.all(|c| c.is_alphanumeric() || "_-.".contains(c))
}

/// The prefix of an element's or attribute's name, when it has one; `None`
/// when `name` is not a name at all.
fn prefix_of(name: &str) -> Option<Option<&str>> {
    match name.split_once(':') {
        None => xml_name(name).then_some(None),
        Some((prefix, local)) => (xml_name(prefix) && xml_name(local)).then_some(Some(prefix)),
    }
}

/// What starts the name of a member that is an XML attribute.
const ATTRIBUTE: char = '@';
/// The member that holds the text of an element with attributes.
const TEXT: &str = "#text";

/// The prefix an attribute declares: `xmlns:p` declares `p`.
fn declared_by(attribute: &str) -> Option<&str> {
    attribute.strip_prefix("xmlns:")
}

/// The namespace prefixes declared around the element being read or
/// written. `xml` always is.
#[derive(Default)]
struct Prefixes(Vec<String>);

impl Prefixes {
    fn declared(&self, prefix: &str) -> bool {
        prefix == "xml" || self.0.iter().any(|p| p == prefix)
    }

    /// Whether the prefix of `name` is declared; an attribute that is a
    /// declaration itself needs none.
    fn covers(&self, name: &str) -> bool {
        name == "xmlns"
            || declared_by(name).is_some()
            || prefix_of(name).is_some_and(|prefix| prefix.is_none_or(|p| self.declared(p)))
    }

    /// Add the prefixes an element's attributes declare.
    fn declare<'a>(
        &mut self,
        attributes: impl Iterator<Item = &'a str>,
    ) -> Result<(), ConvertError> {
        for name in attributes {
            if let Some(prefix) = declared_by(name) {
                if !xml_name(prefix) || matches!(prefix, "xml" | "xmlns") {
                    return Err(xml_invalid(&format!(
                        "'{name}' does not declare a usable prefix"
                    )));
                }
                self.0.push(prefix.to_string());
            }
        }
        Ok(())
    }
}

fn undeclared(name: &str) -> String {
    format!(
        "the prefix of '{name}' is not declared (an xmlns:{} attribute on it or around it)",
        name.split(':').next().unwrap_or_default()
    )
}

fn xml_invalid(why: &str) -> ConvertError {
    ConvertError::Invalid("XML", why.to_string())
}

fn entities(text: &str) -> Result<String, ConvertError> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let (name, after) = rest[i + 1..]
            .split_once(';')
            .ok_or_else(|| xml_invalid("an '&' that starts no entity"))?;
        let c = match name {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => name
                .strip_prefix("#x")
                .map(|h| u32::from_str_radix(h, 16))
                .or_else(|| name.strip_prefix('#').map(str::parse::<u32>))
                .and_then(Result::ok)
                .and_then(char::from_u32),
        };
        out.push(c.ok_or_else(|| lossy(format!("the entity '&{name};' is not a standard one")))?);
        rest = after;
    }
    out.push_str(rest);
    Ok(out)
}

struct Xml<'a> {
    rest: &'a str,
    prefixes: Prefixes,
}

impl<'a> Xml<'a> {
    fn eat(&mut self, token: &str) -> bool {
        match self.rest.strip_prefix(token) {
            Some(r) => {
                self.rest = r;
                true
            }
            None => false,
        }
    }

    fn until(&mut self, end: &str) -> Result<&'a str, ConvertError> {
        let (before, after) = self
            .rest
            .split_once(end)
            .ok_or_else(|| xml_invalid("it ends early"))?;
        self.rest = after;
        Ok(before)
    }

    fn extras() -> ConvertError {
        lossy("comments, DOCTYPE and processing instructions have no place in the other formats")
    }

    /// The attributes of a start tag, up to its `>` or `/>`, in the order
    /// written. A value is read as an XML parser reads it: a line break or
    /// tab written in it is a space.
    fn attributes(&mut self) -> Result<Vec<(String, String)>, ConvertError> {
        let mut found: Vec<(String, String)> = Vec::new();
        loop {
            self.rest = self.rest.trim_start();
            if self.rest.starts_with(['/', '>']) {
                return Ok(found);
            }
            let end = self
                .rest
                .find(|c: char| c.is_whitespace() || matches!(c, '=' | '/' | '>'))
                .ok_or_else(|| xml_invalid("it ends early"))?;
            let name = &self.rest[..end];
            self.rest = self.rest[end..].trim_start();
            if !self.eat("=") {
                return Err(xml_invalid("an attribute has no value"));
            }
            self.rest = self.rest.trim_start();
            let quote = match self.rest.chars().next() {
                Some(q @ ('"' | '\'')) => q,
                _ => return Err(xml_invalid("an attribute's value is not in quotes")),
            };
            self.rest = &self.rest[1..];
            let mut buffer = [0u8; 4];
            let raw = self.until(quote.encode_utf8(&mut buffer))?;
            if raw.contains('<') {
                return Err(xml_invalid("an attribute's value holds a '<'"));
            }
            if name != "xmlns" && declared_by(name).is_none() && prefix_of(name).is_none() {
                return Err(xml_invalid("a bad attribute name"));
            }
            if found.iter().any(|(n, _)| n == name) {
                return Err(xml_invalid("an attribute is written twice"));
            }
            let spaced = raw.replace("\r\n", " ").replace(['\r', '\n', '\t'], " ");
            found.push((name.to_string(), entities(&spaced)?));
        }
    }

    fn element(&mut self, depth: usize) -> Result<(String, Node), ConvertError> {
        if depth > MAX_DEPTH {
            return Err(ConvertError::Unsupported("it is nested too deeply".into()));
        }
        if !self.eat("<") {
            return Err(xml_invalid("an element was expected"));
        }
        if self.rest.starts_with(['!', '?']) {
            return Err(Self::extras());
        }
        let end = self
            .rest
            .find(|c: char| c.is_whitespace() || c == '/' || c == '>')
            .ok_or_else(|| xml_invalid("it ends early"))?;
        let name = self.rest[..end].to_string();
        self.rest = &self.rest[end..];
        if prefix_of(&name).is_none() {
            return Err(xml_invalid("a bad element name"));
        }
        let attributes = self.attributes()?;
        // What this element declares holds for it and for what is inside.
        let outer = self.prefixes.0.len();
        self.prefixes
            .declare(attributes.iter().map(|(n, _)| n.as_str()))?;
        let names =
            std::iter::once(name.as_str()).chain(attributes.iter().map(|(n, _)| n.as_str()));
        if let Some(bad) = names.into_iter().find(|n| !self.prefixes.covers(n)) {
            return Err(xml_invalid(&undeclared(bad)));
        }
        let mut members: Vec<(String, Node)> = attributes
            .into_iter()
            .map(|(n, v)| (format!("{ATTRIBUTE}{n}"), Node::Text(v)))
            .collect();
        let content = if self.eat("/>") {
            Node::Text(String::new())
        } else {
            if !self.eat(">") {
                return Err(xml_invalid("a start tag is not closed"));
            }
            self.content(&name, depth)?
        };
        self.prefixes.0.truncate(outer);
        if members.is_empty() {
            return Ok((name, content));
        }
        match content {
            Node::Object(children) => members.extend(children),
            Node::Text(text) if text.is_empty() => {}
            text => members.push((TEXT.to_string(), text)),
        }
        Ok((name, Node::Object(members)))
    }

    /// What stands between the start tag of `name` and its end tag: text,
    /// or child elements.
    fn content(&mut self, name: &str, depth: usize) -> Result<Node, ConvertError> {
        let mut text = String::new();
        let mut children = Vec::new();
        loop {
            if self.eat("</") {
                if self.until(">")?.trim_end() != name {
                    return Err(xml_invalid("an end tag does not match its start tag"));
                }
                break;
            } else if self.eat("<![CDATA[") {
                text.push_str(self.until("]]>")?);
            } else if self.rest.starts_with('<') {
                children.push(self.element(depth + 1)?);
            } else {
                let end = self
                    .rest
                    .find('<')
                    .ok_or_else(|| xml_invalid("an element is not closed"))?;
                text.push_str(&entities(&self.rest[..end].replace("\r\n", "\n"))?);
                self.rest = &self.rest[end..];
            }
        }
        if children.is_empty() {
            return Ok(Node::Text(text));
        }
        if !text.trim().is_empty() {
            return Err(lossy(
                "text mixed with elements has no place in the other formats",
            ));
        }
        grouped(children)
    }
}

/// Child elements as an object, a repeated element as a list.
fn grouped(children: Vec<(String, Node)>) -> Result<Node, ConvertError> {
    let mut groups: Vec<(String, Vec<Node>)> = Vec::new();
    let mut names = BTreeSet::new();
    for (name, node) in children {
        match groups.last_mut() {
            Some((last, nodes)) if *last == name => nodes.push(node),
            _ => {
                if !names.insert(name.clone()) {
                    return Err(lossy(format!(
                        "the '{name}' elements have others between them, and their order would be lost"
                    )));
                }
                groups.push((name, vec![node]));
            }
        }
    }
    Ok(Node::Object(
        groups
            .into_iter()
            .map(|(name, mut nodes)| {
                let node = if nodes.len() == 1 {
                    nodes.remove(0)
                } else {
                    Node::List(nodes)
                };
                (name, node)
            })
            .collect(),
    ))
}

/// Whether a member is an attribute or the text of its element, not a
/// child element.
fn of_the_element(name: &str) -> bool {
    name.starts_with(ATTRIBUTE) || name == TEXT
}

/// Whether an object needs `<root>` around it: it is not one element, or
/// it holds attributes or text, which need an element to be on.
fn wraps(members: &[(String, Node)]) -> bool {
    !matches!(
        members,
        [(name, node)] if name != "root" && !of_the_element(name) && !matches!(node, Node::List(_))
    )
}

fn parse_xml(body: &str) -> Result<Vec<(String, Node)>, ConvertError> {
    let mut xml = Xml {
        rest: body.trim_start_matches('\u{feff}').trim_start(),
        prefixes: Prefixes::default(),
    };
    if xml.eat("<?xml ") {
        xml.until("?>")?;
        xml.rest = xml.rest.trim_start();
    }
    let (name, content) = xml.element(0)?;
    if !xml.rest.trim().is_empty() {
        return Err(if xml.rest.trim_start().starts_with("<!") {
            Xml::extras()
        } else {
            xml_invalid("there is more after the root element")
        });
    }
    Ok(match content {
        Node::Object(inner) if name == "root" && wraps(&inner) => inner,
        other => vec![(name, other)],
    })
}

fn xml_text(s: &str, out: &mut String) -> Result<(), ConvertError> {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#13;"),
            '\t' | '\n' => out.push(c),
            c if c < ' ' || c == '\u{fffe}' || c == '\u{ffff}' => {
                return Err(lossy("a value has a character XML cannot carry"));
            }
            c => out.push(c),
        }
    }
    Ok(())
}

/// An attribute's value between double quotes. A line break or tab is
/// written as a character reference: written out, a parser reads a space.
fn xml_attribute(s: &str, out: &mut String) -> Result<(), ConvertError> {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#9;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            c if c < ' ' || c == '\u{fffe}' || c == '\u{ffff}' => {
                return Err(lossy("a value has a character XML cannot carry"));
            }
            c => out.push(c),
        }
    }
    Ok(())
}

/// An object's members as XML writes them.
#[derive(Default)]
struct Split<'a> {
    /// Name and value of each attribute.
    attributes: Vec<(&'a str, &'a str)>,
    /// The members after the attributes: child elements, or the text.
    rest: &'a [(String, Node)],
}

/// The attributes at the head of `members`, and the members after them.
/// Attributes come first: XML has them in the start tag, so one after a
/// child element would come back in another place.
fn attributes_first<'a>(
    element: &str,
    members: &'a [(String, Node)],
) -> Result<Split<'a>, ConvertError> {
    let count = members
        .iter()
        .take_while(|(name, _)| name.starts_with(ATTRIBUTE))
        .count();
    let (head, rest) = members.split_at(count);
    if let Some((late, _)) = rest.iter().find(|(name, _)| name.starts_with(ATTRIBUTE)) {
        return Err(lossy(format!(
            "the attribute '{late}' of '{element}' comes after other members; XML writes attributes first"
        )));
    }
    let mut attributes = Vec::with_capacity(count);
    for (name, value) in head {
        let name = &name[ATTRIBUTE.len_utf8()..];
        let value = value.scalar().ok_or_else(|| {
            lossy(format!(
                "the attribute '{name}' of '{element}' is not text, a number or a boolean"
            ))
        })?;
        attributes.push((name, value));
    }
    Ok(Split { attributes, rest })
}

fn element(
    name: &str,
    node: &Node,
    prefixes: &mut Prefixes,
    out: &mut String,
) -> Result<(), ConvertError> {
    if prefix_of(name).is_none() {
        return Err(lossy(format!("'{name}' is not a usable XML element name")));
    }
    let Split {
        attributes,
        rest: members,
    } = match node {
        Node::Object(members) => attributes_first(name, members)?,
        _ => Split::default(),
    };
    let outer = prefixes.0.len();
    prefixes.declare(attributes.iter().map(|(n, _)| *n))?;
    out.push('<');
    out.push_str(name);
    for (attribute, value) in &attributes {
        if *attribute != "xmlns"
            && declared_by(attribute).is_none()
            && prefix_of(attribute).is_none()
        {
            return Err(lossy(format!(
                "'{attribute}' is not a usable XML attribute name"
            )));
        }
        out.push(' ');
        out.push_str(attribute);
        out.push_str("=\"");
        xml_attribute(value, out)?;
        out.push('"');
    }
    let names = std::iter::once(name).chain(attributes.iter().map(|(n, _)| *n));
    if let Some(bad) = names.into_iter().find(|n| !prefixes.covers(n)) {
        return Err(lossy(undeclared(bad)));
    }
    out.push('>');
    match node {
        Node::Null => return Err(lossy("XML has no way to write null")),
        Node::List(_) => return Err(lossy("XML cannot hold a list of lists")),
        Node::Object(all) if all.is_empty() => {
            return Err(lossy("XML cannot tell an empty object from empty text"));
        }
        Node::Object(_) => match members {
            // Attributes alone: an element with nothing in it.
            [] => {}
            [(key, text)] if key == TEXT => {
                let text = text.scalar().ok_or_else(|| {
                    lossy(format!(
                        "the text of '{name}' is not text, a number or a boolean"
                    ))
                })?;
                xml_text(text, out)?;
            }
            _ => {
                if members.iter().any(|(key, _)| key == TEXT) {
                    return Err(lossy(format!(
                        "'{name}' has both text and elements, and XML read back would not say where the text was"
                    )));
                }
                for (key, value) in members {
                    member(key, value, prefixes, out)?;
                }
            }
        },
        Node::Bool(_) | Node::Number(_) | Node::Text(_) => {
            xml_text(node.scalar().unwrap_or_default(), out)?;
        }
    }
    prefixes.0.truncate(outer);
    out.push_str("</");
    out.push_str(name);
    out.push('>');
    Ok(())
}

fn member(
    name: &str,
    node: &Node,
    prefixes: &mut Prefixes,
    out: &mut String,
) -> Result<(), ConvertError> {
    let Node::List(items) = node else {
        return element(name, node, prefixes, out);
    };
    if items.len() < 2 {
        return Err(lossy(format!(
            "XML cannot say that '{name}' is a list of fewer than two items"
        )));
    }
    for item in items {
        element(name, item, prefixes, out)?;
    }
    Ok(())
}

fn write_xml(members: Vec<(String, Node)>) -> Result<String, ConvertError> {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    let mut prefixes = Prefixes::default();
    // {"root": {...}} whose members would not be wrapped is its own root.
    let own_root = matches!(
        members.as_slice(),
        [(name, Node::Object(inner))] if name == "root" && !inner.is_empty() && !wraps(inner)
    );
    if !own_root && wraps(&members) {
        element("root", &Node::Object(members), &mut prefixes, &mut out)?;
    } else {
        for (name, node) in &members {
            element(name, node, &mut prefixes, &mut out)?;
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- request

/// `body`, written as `from`, rewritten as `to`.
pub fn convert_body(body: &str, from: BodyFormat, to: BodyFormat) -> Result<String, ConvertError> {
    if body.trim().is_empty() {
        return Err(ConvertError::NoBody);
    }
    let members = match from {
        BodyFormat::Form => parse_form(body)?,
        BodyFormat::Json => parse_json(body)?,
        BodyFormat::Xml => parse_xml(body)?,
    };
    if members.is_empty() {
        return Err(lossy("there are no values to write"));
    }
    match to {
        BodyFormat::Form => write_form(&members),
        BodyFormat::Json => {
            let mut out = String::new();
            write_json(&Node::Object(members), &mut out);
            Ok(out)
        }
        BodyFormat::Xml => write_xml(members),
    }
}

/// The format of a body from its Content-Type, else from how it looks.
fn detect(content_type: &str, body: &str) -> Result<BodyFormat, ConvertError> {
    let kind = content_type.to_ascii_lowercase();
    if kind.starts_with("multipart/") {
        return Err(ConvertError::Unsupported(
            "it is multipart; use Change body encoding first".into(),
        ));
    }
    let trimmed = body.trim();
    if kind.contains("x-www-form-urlencoded") {
        Ok(BodyFormat::Form)
    } else if kind.contains("json") || trimmed.starts_with(['{', '[']) {
        Ok(BodyFormat::Json)
    } else if kind.contains("xml") || trimmed.starts_with('<') {
        Ok(BodyFormat::Xml)
    } else if trimmed.contains('=') && !trimmed.contains(char::is_whitespace) {
        Ok(BodyFormat::Form)
    } else {
        Err(ConvertError::Unsupported(
            "it is not form data, JSON or XML".into(),
        ))
    }
}

/// The request with its body converted to `to` and Content-Type and
/// Content-Length set to match. A body already in that format leaves the
/// request as it is.
pub fn convert_request(request: &str, to: BodyFormat) -> Result<String, ConvertError> {
    let (head, body) = request
        .split_once("\r\n\r\n")
        .or_else(|| request.split_once("\n\n"))
        .ok_or(ConvertError::NoBody)?;
    if body.trim().is_empty() {
        return Err(ConvertError::NoBody);
    }
    let newline = if request.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let lines: Vec<&str> = head.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let name_of = |line: &str| {
        line.split_once(':')
            .map(|(k, _)| k.trim().to_ascii_lowercase())
            .unwrap_or_default()
    };
    let value_of = |name: &str| {
        lines
            .iter()
            .skip(1)
            .find(|l| name_of(l) == name)
            .and_then(|l| l.split_once(':'))
            .map(|(_, v)| v.trim())
    };
    if value_of("transfer-encoding").is_some()
        || value_of("content-encoding").is_some_and(|v| !v.eq_ignore_ascii_case("identity"))
    {
        return Err(ConvertError::Unsupported(
            "it is chunked or compressed".into(),
        ));
    }
    let from = detect(value_of("content-type").unwrap_or_default(), body)?;
    if from == to {
        return Ok(request.to_string());
    }
    let new_body = convert_body(body, from, to).map_err(|e| match e {
        ConvertError::Lossy(why) => lossy(format!("{why} ({} to {})", from.label(), to.label())),
        other => other,
    })?;
    let mut out: Vec<String> = Vec::new();
    let mut at = None;
    for (i, line) in lines.iter().enumerate() {
        match name_of(line).as_str() {
            "content-type" if i > 0 => at = at.or(Some(out.len())),
            "content-length" if i > 0 => {}
            _ => out.push((*line).to_string()),
        }
    }
    let at = at.unwrap_or(out.len());
    out.splice(
        at..at,
        [
            format!("Content-Type: {}", to.content_type()),
            format!("Content-Length: {}", new_body.len()),
        ],
    );
    Ok(format!("{}{newline}{newline}{new_body}", out.join(newline)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use BodyFormat::{Form, Json, Xml};

    const DECL: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";

    fn both_ways(a: &str, fa: BodyFormat, b: &str, fb: BodyFormat) {
        assert_eq!(convert_body(a, fa, fb).as_deref(), Ok(b), "{a}");
        assert_eq!(convert_body(b, fb, fa).as_deref(), Ok(a), "{b}");
    }

    #[test]
    fn a_form_and_json_convert_both_ways_with_nesting_and_lists() {
        both_ways(
            "a%20b=1&u[name]=x%26y&t=1&t=2&one[]=z",
            Form,
            r#"{"a b":"1","u":{"name":"x&y"},"t":["1","2"],"one":["z"]}"#,
            Json,
        );
    }

    #[test]
    fn json_numbers_and_booleans_keep_their_text() {
        let json = r#"{"n":12345678901234567890.50,"b":true}"#;
        assert_eq!(
            convert_body(json, Json, Form).as_deref(),
            Ok("n=12345678901234567890.50&b=true")
        );
        assert_eq!(
            convert_body("n=1&b=true", Form, Json).as_deref(),
            Ok(r#"{"n":"1","b":"true"}"#)
        );
    }

    #[test]
    fn xml_has_one_root_element_and_comes_back_the_same() {
        for (json, xml) in [
            (
                r#"{"order":{"id":"7","item":["a","b"]}}"#,
                "<order><id>7</id><item>a</item><item>b</item></order>",
            ),
            (
                r#"{"a":"1","b":"<&>"}"#,
                "<root><a>1</a><b>&lt;&amp;&gt;</b></root>",
            ),
            (r#"{"root":{"a":"1"}}"#, "<root><a>1</a></root>"),
            (r#"{"root":"x"}"#, "<root><root>x</root></root>"),
        ] {
            both_ways(json, Json, &format!("{DECL}{xml}"), Xml);
        }
    }

    #[test]
    fn a_form_and_xml_convert_both_ways() {
        both_ways(
            "u[id]=7&u[tag]=a&u[tag]=b",
            Form,
            &format!("{DECL}<u><id>7</id><tag>a</tag><tag>b</tag></u>"),
            Xml,
        );
    }

    #[test]
    fn what_would_be_lost_is_refused() {
        for (body, from, to) in [
            (r#"{"a":null}"#, Json, Form),
            (r#"{"a":[]}"#, Json, Form),
            (r#"{"a":{}}"#, Json, Xml),
            (r#"{"a":[{"b":1}]}"#, Json, Form),
            (r#"{"a":[1]}"#, Json, Xml),
            (r#"{"a":1,"a":2}"#, Json, Form),
            (r#"{"a[b]":1}"#, Json, Form),
            (r#"{"a b":1}"#, Json, Xml),
            (r#"[1,2]"#, Json, Form),
            ("a=1&flag", Form, Json),
            ("a=1&a[b]=2", Form, Json),
            ("a[=1", Form, Json),
            ("a=%ff", Form, Json),
            ("<a>t<b/></a>", Xml, Json),
            ("<a x=\"1\">t<b/></a>", Xml, Json),
            ("<a><b/><c/><b/></a>", Xml, Json),
            ("<!DOCTYPE a><a/>", Xml, Json),
            ("<a><!-- c --></a>", Xml, Json),
        ] {
            assert!(
                matches!(convert_body(body, from, to), Err(ConvertError::Lossy(_))),
                "{body}: {:?}",
                convert_body(body, from, to)
            );
        }
        for (body, from) in [("{", Json), ("<a></b>", Xml), ("<a/><b/>", Xml)] {
            assert!(
                matches!(
                    convert_body(body, from, Form),
                    Err(ConvertError::Invalid(..))
                ),
                "{body}"
            );
        }
        assert!(convert_body(&"[".repeat(100_000), Json, Form).is_err());
    }

    #[test]
    fn the_request_gets_the_new_type_and_length() {
        let req = "POST /a HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\nX-A: 1\r\n\r\nq=%C3%A9";
        let got = convert_request(req, Json).unwrap();
        assert_eq!(
            got,
            "POST /a HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/json\r\nContent-Length: 10\r\nX-A: 1\r\n\r\n{\"q\":\"é\"}"
        );
        assert_eq!(convert_request(&got, Json).as_ref(), Ok(&got));
    }

    #[test]
    fn a_request_that_cannot_be_converted_says_why() {
        let get = "GET / HTTP/1.1\r\nHost: h.test\r\n\r\n";
        assert_eq!(convert_request(get, Json), Err(ConvertError::NoBody));
        let multi = "POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=b\r\n\r\n--b--";
        assert!(convert_request(multi, Json).is_err());
        let null = "POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"a\":null}";
        let why = convert_request(null, Form).unwrap_err().to_string();
        assert!(why.contains("null"), "{why}");
    }

    /// The PROPFIND body of RFC 4918 section 9.1.3: two prefixes, the second
    /// declared on an inner element, and empty elements.
    const PROPFIND: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
     <D:propfind xmlns:D="DAV:">
       <D:prop xmlns:R="http://ns.example.com/boxschema/">
         <R:bigbox/>
         <R:author/>
         <R:DingALing/>
         <R:Random/>
       </D:prop>
     </D:propfind>
"#;

    /// The `<rpc>` of RFC 6241 section 4.1: an attribute, a default
    /// namespace, and another default namespace inside it.
    const RPC: &str = r#"<rpc message-id="101"
          xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
       <my-own-method xmlns="http://example.net/me/my-own/1.0">
         <my-first-parameter>14</my-first-parameter>
         <another-parameter>fred</another-parameter>
       </my-own-method>
     </rpc>"#;

    #[test]
    fn namespaces_of_the_rfc_examples_stay_as_prefixes_and_declarations() {
        let json = convert_body(PROPFIND, Xml, Json).unwrap();
        assert_eq!(
            json,
            r#"{"D:propfind":{"@xmlns:D":"DAV:","D:prop":{"@xmlns:R":"http://ns.example.com/boxschema/","R:bigbox":"","R:author":"","R:DingALing":"","R:Random":""}}}"#
        );
        let xml = convert_body(&json, Json, Xml).unwrap();
        assert_eq!(
            xml,
            format!(
                "{DECL}<D:propfind xmlns:D=\"DAV:\"><D:prop xmlns:R=\"http://ns.example.com/boxschema/\"><R:bigbox></R:bigbox><R:author></R:author><R:DingALing></R:DingALing><R:Random></R:Random></D:prop></D:propfind>"
            )
        );
        // What was written reads back to the same values.
        assert_eq!(convert_body(&xml, Xml, Json).unwrap(), json);

        let json = convert_body(RPC, Xml, Json).unwrap();
        assert_eq!(
            json,
            r#"{"rpc":{"@message-id":"101","@xmlns":"urn:ietf:params:xml:ns:netconf:base:1.0","my-own-method":{"@xmlns":"http://example.net/me/my-own/1.0","my-first-parameter":"14","another-parameter":"fred"}}}"#
        );
        both_ways(
            &json,
            Json,
            &format!(
                "{DECL}<rpc message-id=\"101\" xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><my-own-method xmlns=\"http://example.net/me/my-own/1.0\"><my-first-parameter>14</my-first-parameter><another-parameter>fred</another-parameter></my-own-method></rpc>"
            ),
            Xml,
        );
    }

    /// From the dead property of RFC 4918 section 4.3: elements that repeat,
    /// each with attributes in single quotes and text, under `xml:lang`.
    #[test]
    fn attributes_text_and_repeated_elements_convert_both_ways() {
        let xml = "<D:prop xml:lang=\"en\" xmlns:D=\"DAV:\">\n  <x:author xmlns:x='http://example.com/ns'>\n    <x:name>Jane Doe</x:name>\n    <x:uri type='email'\n           added='2005-11-26'>mailto:jane.doe@example.com</x:uri>\n    <x:uri type='web'\n           added='2005-11-27'>http://www.example.com</x:uri>\n  </x:author>\n</D:prop>";
        let json = r##"{"D:prop":{"@xml:lang":"en","@xmlns:D":"DAV:","x:author":{"@xmlns:x":"http://example.com/ns","x:name":"Jane Doe","x:uri":[{"@type":"email","@added":"2005-11-26","#text":"mailto:jane.doe@example.com"},{"@type":"web","@added":"2005-11-27","#text":"http://www.example.com"}]}}}"##;
        assert_eq!(convert_body(xml, Xml, Json).as_deref(), Ok(json));
        both_ways(
            json,
            Json,
            &format!(
                "{DECL}<D:prop xml:lang=\"en\" xmlns:D=\"DAV:\"><x:author xmlns:x=\"http://example.com/ns\"><x:name>Jane Doe</x:name><x:uri type=\"email\" added=\"2005-11-26\">mailto:jane.doe@example.com</x:uri><x:uri type=\"web\" added=\"2005-11-27\">http://www.example.com</x:uri></x:author></D:prop>"
            ),
            Xml,
        );
        // A form names an attribute like any other member.
        both_ways(
            "u[%40id]=7&u[%40role]=a%20b&u[name]=x",
            Form,
            &format!("{DECL}<u id=\"7\" role=\"a b\"><name>x</name></u>"),
            Xml,
        );
        both_ways(
            "u[%40id]=7&u[%23text]=x",
            Form,
            r##"{"u":{"@id":"7","#text":"x"}}"##,
            Json,
        );
    }

    #[test]
    fn an_attribute_is_read_as_a_parser_reads_it_and_written_so_that_it_comes_back() {
        // Entities and character references are decoded; a line break or
        // tab written in a value is a space, as XML says.
        let xml = "<a t=\"x&amp;y &lt; &quot;z&#10;w\" u='it&apos;s \"q\"' v=\"one\ntwo\tthree\" w = \"\"/>";
        let json = r#"{"a":{"@t":"x&y < \"z\nw","@u":"it's \"q\"","@v":"one two three","@w":""}}"#;
        assert_eq!(convert_body(xml, Xml, Json).as_deref(), Ok(json));
        // Written back, what a parser would change is escaped.
        let written = convert_body(json, Json, Xml).unwrap();
        assert_eq!(
            written,
            format!(
                "{DECL}<a t=\"x&amp;y &lt; &quot;z&#10;w\" u=\"it's &quot;q&quot;\" v=\"one two three\" w=\"\"></a>"
            )
        );
        assert_eq!(convert_body(&written, Xml, Json).as_deref(), Ok(json));
        // Numbers and booleans are attribute values too; they come back as text.
        assert_eq!(
            convert_body(r#"{"a":{"@n":1.50,"@b":true,"c":"x"}}"#, Json, Xml).unwrap(),
            format!("{DECL}<a n=\"1.50\" b=\"true\"><c>x</c></a>")
        );
    }

    #[test]
    fn attributes_and_text_of_the_root_need_an_element_to_be_on() {
        // Attributes on <root> come back as members of the body itself.
        both_ways(
            r#"{"@v":"2","a":"1","b":"2"}"#,
            Json,
            &format!("{DECL}<root v=\"2\"><a>1</a><b>2</b></root>"),
            Xml,
        );
        both_ways(
            r##"{"@v":"2","#text":"x"}"##,
            Json,
            &format!("{DECL}<root v=\"2\">x</root>"),
            Xml,
        );
        both_ways(
            r#"{"@v":"2"}"#,
            Json,
            &format!("{DECL}<root v=\"2\"></root>"),
            Xml,
        );
        // A root of another name keeps them inside it.
        both_ways(
            r#"{"e":{"@v":"2","a":"1"}}"#,
            Json,
            &format!("{DECL}<e v=\"2\"><a>1</a></e>"),
            Xml,
        );
        both_ways(
            r#"{"root":{"@v":"2","a":"1"}}"#,
            Json,
            &format!("{DECL}<root><root v=\"2\"><a>1</a></root></root>"),
            Xml,
        );
    }

    #[test]
    fn attributes_and_prefixes_that_would_not_come_back_are_refused() {
        let why = |body: &str, from, to| match convert_body(body, from, to) {
            Err(ConvertError::Lossy(why) | ConvertError::Invalid(_, why)) => why,
            other => panic!("{body}: {other:?}"),
        };
        // JSON to XML.
        assert!(
            why(r#"{"a":{"b":"1","@id":"2"}}"#, Json, Xml).contains("comes after other members")
        );
        assert!(
            why(r#"{"a":{"@id":{"x":"1"}}}"#, Json, Xml)
                .contains("is not text, a number or a boolean")
        );
        assert!(why(r#"{"a":{"@id":null}}"#, Json, Xml).contains("is not text"));
        assert!(
            why(r##"{"a":{"@id":"1","#text":"t","b":"2"}}"##, Json, Xml)
                .contains("both text and elements")
        );
        assert!(
            why(r##"{"a":{"@id":"1","#text":["t","u"]}}"##, Json, Xml).contains("the text of 'a'")
        );
        assert!(
            why(r#"{"a":{"@b c":"1"}}"#, Json, Xml).contains("not a usable XML attribute name")
        );
        assert!(why(r#"{"p:a":"1"}"#, Json, Xml).contains("the prefix of 'p:a' is not declared"));
        assert!(
            why(r#"{"a":{"@p:b":"1"}}"#, Json, Xml).contains("the prefix of 'p:b' is not declared")
        );
        assert!(
            why(r#"{"a":{"b":{"@xmlns:p":"u"},"p:c":"1"}}"#, Json, Xml)
                .contains("'p:c' is not declared")
        );
        assert!(why(r#"{"a:b:c":"1"}"#, Json, Xml).contains("not a usable XML element name"));
        assert!(
            why(r#"{"a":{"@xmlns:xml":"u"}}"#, Json, Xml)
                .contains("does not declare a usable prefix")
        );
        assert!(
            why("{\"a\":{\"@b\":\"\\u0001\"}}", Json, Xml).contains("a character XML cannot carry")
        );
        // A declaration covers the element it is on and what is inside it.
        assert!(convert_body(r#"{"p:a":{"@xmlns:p":"u","p:b":{"@p:c":"1"}}}"#, Json, Xml).is_ok());
        // XML in.
        assert!(why("<p:a>1</p:a>", Xml, Json).contains("the prefix of 'p:a' is not declared"));
        assert!(why("<a p:b=\"1\"/>", Xml, Json).contains("'p:b' is not declared"));
        assert!(
            why("<a><b xmlns:p=\"u\"/><p:c/></a>", Xml, Json).contains("'p:c' is not declared")
        );
        assert!(why("<a b=\"1\" b=\"2\"/>", Xml, Json).contains("written twice"));
        assert!(why("<a b=1/>", Xml, Json).contains("not in quotes"));
        assert!(why("<a b/>", Xml, Json).contains("has no value"));
        assert!(why("<a b=\"<\"/>", Xml, Json).contains("holds a '<'"));
        assert!(why("<a b=\"1/>", Xml, Json).contains("ends early"));
        assert!(why("<a 1b=\"1\"/>", Xml, Json).contains("bad attribute name"));
        assert!(why("<a b=\"&nbsp;\"/>", Xml, Json).contains("not a standard one"));
        assert!(
            why("<a xmlns:xmlns=\"u\"/>", Xml, Json).contains("does not declare a usable prefix")
        );
    }

    #[test]
    fn a_request_with_attributes_and_namespaces_converts_and_comes_back() {
        let request = format!(
            "POST /netconf HTTP/1.1\r\nHost: h.test\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Length: {}\r\n\r\n{RPC}",
            RPC.len()
        );
        let json = convert_request(&request, Json).unwrap();
        let body = r#"{"rpc":{"@message-id":"101","@xmlns":"urn:ietf:params:xml:ns:netconf:base:1.0","my-own-method":{"@xmlns":"http://example.net/me/my-own/1.0","my-first-parameter":"14","another-parameter":"fred"}}}"#;
        assert_eq!(
            json,
            format!(
                "POST /netconf HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        );
        let form = convert_request(&json, Form).unwrap();
        assert!(form.ends_with(
            "rpc[%40message-id]=101&rpc[%40xmlns]=urn%3Aietf%3Aparams%3Axml%3Ans%3Anetconf%3Abase%3A1.0&rpc[my-own-method][%40xmlns]=http%3A%2F%2Fexample.net%2Fme%2Fmy-own%2F1.0&rpc[my-own-method][my-first-parameter]=14&rpc[my-own-method][another-parameter]=fred"
        ));
        let xml = convert_request(&form, Xml).unwrap();
        assert!(xml.contains("Content-Type: application/xml\r\n"));
        assert!(xml.ends_with(
            "<rpc message-id=\"101\" xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><my-own-method xmlns=\"http://example.net/me/my-own/1.0\"><my-first-parameter>14</my-first-parameter><another-parameter>fred</another-parameter></my-own-method></rpc>"
        ));
        assert_eq!(convert_request(&xml, Json).unwrap(), json);
    }
}
