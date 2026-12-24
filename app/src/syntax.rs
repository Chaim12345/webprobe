//! Colours for the parts of a message body.
//!
//! The lines of a message are read once, from the first, because a comment or
//! a script can run over many of them. What is kept is four bytes for each
//! change of colour, so painting a row looks up its own part and reads nothing
//! else. The readers are forgiving: a cut or broken body is coloured as far as
//! it makes sense, and no text is ever changed.

use crate::body_kind::BodyKind;
use crate::theme::EditorColours;
use eframe::egui::Color32;
use eframe::egui::cache::{ComputerMut, FrameCache};
use std::sync::Arc;

/// Which part of a message a line is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LineKind {
    First,
    Header,
    Body,
}

/// What a piece of text is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Token {
    /// Plain text, in the colour of its line.
    Plain,
    /// The name of a member, an attribute, a parameter or a property.
    Name,
    /// A number, or the value of a parameter or a property.
    Value,
    /// A quoted string.
    Quoted,
    /// A tag, or a style rule's selector.
    Tag,
    /// A word of the language: `true`, `function`, `@media`.
    Keyword,
    Comment,
}

impl Token {
    const ALL: [Token; 7] = [
        Token::Plain,
        Token::Name,
        Token::Value,
        Token::Quoted,
        Token::Tag,
        Token::Keyword,
        Token::Comment,
    ];

    fn colour(self, ec: &EditorColours, plain: Color32) -> Color32 {
        match self {
            Token::Plain => plain,
            Token::Name => ec.param_name,
            Token::Value => ec.param_value,
            Token::Quoted => ec.literal_string,
            Token::Tag => ec.tag_name,
            Token::Keyword => ec.keyword,
            Token::Comment => ec.comment,
        }
    }
}

/// A token and the byte of its line it starts at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Start(u32);

impl Start {
    /// Previews are far shorter than this; anything after it stays plain.
    const FARTHEST: usize = (1 << 28) - 1;

    fn new(at: usize, token: Token) -> Self {
        Self((at.min(Self::FARTHEST) as u32) << 4 | token as u32)
    }

    fn at(self) -> usize {
        (self.0 >> 4) as usize
    }

    fn token(self) -> Token {
        Token::ALL[(self.0 & 0xf) as usize]
    }
}

/// The tokens of a message's lines.
#[derive(Debug, Default)]
pub struct Tokens {
    starts: Vec<Start>,
    /// Where each line's tokens start, and the end of the last.
    lines: Vec<u32>,
}

impl Tokens {
    /// Read the lines of a message with a body of this kind.
    pub fn of<'a>(kind: BodyKind, lines: impl Iterator<Item = (LineKind, &'a str)>) -> Self {
        let mut reader = Reader::new(kind);
        for (kind, line) in lines {
            reader.tokens.lines.push(reader.tokens.starts.len() as u32);
            match kind {
                LineKind::First => reader.request_line(line),
                LineKind::Header => {}
                LineKind::Body => reader.line(line),
            }
        }
        let end = reader.tokens.starts.len() as u32;
        reader.tokens.lines.push(end);
        reader.tokens
    }

    /// The colours of bytes `a..b` of line `n`, as (start, end, colour) from
    /// `a` on, in order and with no gaps.
    pub fn spans(
        &self,
        n: usize,
        (a, b): (usize, usize),
        ec: &EditorColours,
        plain: Color32,
    ) -> Vec<(usize, usize, Color32)> {
        let line = match self.lines.get(n..n + 2) {
            Some(&[from, to]) => &self.starts[from as usize..to as usize],
            _ => &[],
        };
        let first = line.partition_point(|s| s.at() <= a).saturating_sub(1);
        let mut out = Vec::new();
        let before = line.get(first).map_or(b, |s| s.at().min(b));
        if before > a {
            out.push((0, before - a, plain));
        }
        for (i, start) in line.iter().enumerate().skip(first) {
            if start.at() >= b {
                break;
            }
            let end = line.get(i + 1).map_or(b, |next| next.at().min(b));
            let from = start.at().max(a);
            if from < end {
                out.push((from - a, end - a, start.token().colour(ec, plain)));
            }
        }
        out
    }
}

/// The format of the body in `lines`, from its header and its first lines.
pub fn message_kind<'a>(lines: impl Iterator<Item = (LineKind, &'a str)>) -> BodyKind {
    const SAMPLE: usize = 1024;
    let mut media = None;
    let mut sample = String::new();
    for (kind, line) in lines {
        match kind {
            LineKind::First => {}
            LineKind::Header => {
                if let Some((name, value)) = line.split_once(':')
                    && name.trim().eq_ignore_ascii_case("content-type")
                {
                    media.get_or_insert(value.trim());
                }
            }
            LineKind::Body => {
                let mut end = line.len().min(SAMPLE);
                while !line.is_char_boundary(end) {
                    end -= 1;
                }
                if !sample.is_empty() || end > 0 {
                    sample.push_str(&line[..end]);
                    sample.push('\n');
                }
                if sample.len() >= SAMPLE {
                    break;
                }
            }
        }
    }
    BodyKind::of(media, &sample)
}

/// Reads the tokens of the text in an editor, which is laid out every frame;
/// egui keeps them until the text changes.
#[derive(Default)]
pub struct EditorTokens;

impl EditorTokens {
    /// An editor lays out all its text at once, so each colour in a longer one
    /// would be paid for in every frame.
    const LONGEST: usize = 64 * 1024;

    /// The tokens of `text`, or `None` when it is too long to colour.
    pub fn get(ctx: &eframe::egui::Context, text: &str) -> Option<Arc<Tokens>> {
        type Cache = FrameCache<Arc<Tokens>, EditorTokens>;
        (text.len() <= Self::LONGEST)
            .then(|| ctx.memory_mut(|m| m.caches.cache::<Cache>().get(text).clone()))
    }
}

impl ComputerMut<&str, Arc<Tokens>> for EditorTokens {
    fn compute(&mut self, text: &str) -> Arc<Tokens> {
        let kind = message_kind(editor_lines(text));
        Arc::new(Tokens::of(kind, editor_lines(text)))
    }
}

/// The lines of a message in an editor, their carriage returns included.
pub fn editor_lines(text: &str) -> impl Iterator<Item = (LineKind, &str)> {
    let mut in_body = false;
    text.split('\n').enumerate().map(move |(i, line)| {
        let kind = if i == 0 {
            LineKind::First
        } else if in_body {
            LineKind::Body
        } else if line.trim_end_matches('\r').is_empty() {
            in_body = true;
            LineKind::Body
        } else {
            LineKind::Header
        };
        (kind, line)
    })
}

/// What a line of a body goes on with from the line before.
#[derive(Clone, Debug, PartialEq)]
enum Within {
    /// Nothing: between tokens.
    Nothing,
    /// `/* ... */`, or `<!-- ... -->` in markup.
    Comment,
    /// A tag; its open quote, and whether a `=` came last.
    Tag { quote: Option<u8>, value: bool },
    /// `<!DOCTYPE ...>` or `<? ... ?>`.
    Declaration,
    /// Template strings, outermost first: the braces open in the `${` each
    /// is in, or `None` in its text.
    Template(Vec<Option<u32>>),
}

struct Reader {
    tokens: Tokens,
    kind: BodyKind,
    within: Within,
    /// Markup: the script or style element the text is in.
    element: Option<(&'static str, BodyKind)>,
    /// Markup: the element whose tag is being read, when its text is code.
    opening: Option<(&'static str, BodyKind)>,
    /// Styles: how many blocks deep, and whether after a property's `:`.
    blocks: u32,
    declared: bool,
    /// Scripts: whether a `/` here would divide.
    after_value: bool,
    /// Scripts: whether a member can start here, after a `{` or a `,`.
    member: bool,
    /// Multipart: the line between parts, and whether in a part's head.
    delimiter: Option<String>,
    part: Option<Part>,
}

/// Where a multipart body is read.
#[derive(Clone, Copy, Debug)]
enum Part {
    Head(Option<BodyKind>),
    /// The first line of a part whose type was not given.
    Start,
    Body(BodyKind),
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') || b >= 0x80
}

/// The end of the word starting at `at`.
fn word_end(line: &[u8], at: usize) -> usize {
    at + line[at..].iter().take_while(|b| is_word(**b)).count()
}

/// The end of the quoted string starting at `at`; a line ends it.
fn string_end(line: &[u8], at: usize) -> usize {
    let mut i = at + 1;
    while i < line.len() {
        match line[i] {
            b'\\' => i += 1,
            b if b == line[at] => return i + 1,
            _ => {}
        }
        i += 1;
    }
    line.len()
}

fn number_end(line: &[u8], at: usize) -> usize {
    let mut i = at + 1;
    while i < line.len()
        && (line[i].is_ascii_alphanumeric()
            || matches!(line[i], b'.' | b'_')
            || matches!(line[i], b'+' | b'-') && matches!(line[i - 1], b'e' | b'E'))
    {
        i += 1;
    }
    i
}

/// Where `what` next is in `line` at or after `at`.
fn find(line: &str, at: usize, what: &str) -> Option<usize> {
    line.get(at..)?.find(what).map(|i| at + i)
}

const SCRIPT_WORDS: &[&str] = &[
    "async",
    "await",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "default",
    "delete",
    "do",
    "else",
    "export",
    "extends",
    "false",
    "finally",
    "for",
    "from",
    "function",
    "if",
    "import",
    "in",
    "instanceof",
    "let",
    "new",
    "null",
    "of",
    "return",
    "super",
    "switch",
    "this",
    "throw",
    "true",
    "try",
    "typeof",
    "undefined",
    "var",
    "void",
    "while",
    "with",
    "yield",
];

/// Of those, the ones a value has ended with.
const VALUE_WORDS: &[&str] = &["false", "null", "super", "this", "true", "undefined"];

const GRAPHQL_WORDS: &[&str] = &[
    "false",
    "fragment",
    "mutation",
    "null",
    "on",
    "query",
    "subscription",
    "true",
];

impl Reader {
    fn new(kind: BodyKind) -> Self {
        Self {
            tokens: Tokens::default(),
            kind,
            within: Within::Nothing,
            element: None,
            opening: None,
            blocks: 0,
            declared: false,
            after_value: false,
            member: false,
            delimiter: None,
            part: None,
        }
    }

    /// What follows from byte `at` of this line is a `token`.
    fn put(&mut self, at: usize, token: Token) {
        let line = self.tokens.lines.last().copied().unwrap_or(0) as usize;
        let before = self.tokens.starts[line..].last().map(|s| s.token());
        if before.unwrap_or(Token::Plain) != token {
            self.tokens.starts.push(Start::new(at, token));
        }
    }

    /// The query of a request line.
    fn request_line(&mut self, line: &str) {
        if line.starts_with("HTTP/") {
            return;
        }
        let target = line.find(' ').map_or(line.len(), |i| i + 1);
        let end = find(line, target, " ").unwrap_or(line.len());
        if let Some(query) = line[..end].find('?') {
            self.parameters(line.as_bytes(), query + 1, end);
            self.put(end, Token::Plain);
        }
    }

    fn line(&mut self, line: &str) {
        self.read(self.kind, line, 0, line.len());
    }

    /// Read bytes `at..end` of `line` as `kind`.
    fn read(&mut self, kind: BodyKind, line: &str, at: usize, end: usize) {
        let bytes = &line.as_bytes()[..end];
        match kind {
            BodyKind::Json => self.json(bytes, at),
            BodyKind::Xml | BodyKind::Html => self.markup(line, at),
            BodyKind::JavaScript => self.script(&line[..end], at),
            BodyKind::GraphQl => self.graphql(bytes, at),
            BodyKind::Css => self.style(&line[..end], at),
            BodyKind::Form => self.parameters(bytes, at, end),
            BodyKind::EventStream => self.event(line, at),
            BodyKind::Multipart => self.multipart(line),
            BodyKind::Text => {}
        }
    }

    /// `name=value&name=value`.
    fn parameters(&mut self, line: &[u8], at: usize, end: usize) {
        let mut name = true;
        let mut i = at;
        while i < end {
            match line[i] {
                b'&' => {
                    self.put(i, Token::Plain);
                    name = true;
                }
                b'=' if name => {
                    self.put(i, Token::Plain);
                    name = false;
                }
                _ => self.put(i, if name { Token::Name } else { Token::Value }),
            }
            i += 1;
        }
    }

    fn json(&mut self, line: &[u8], at: usize) {
        let mut i = at;
        while i < line.len() {
            let (end, token) = match line[i] {
                b'"' => {
                    let end = string_end(line, i);
                    let after = line[end..].iter().find(|b| !b.is_ascii_whitespace());
                    let token = if after == Some(&b':') {
                        Token::Name
                    } else {
                        Token::Quoted
                    };
                    (end, token)
                }
                b'-' | b'0'..=b'9' => (number_end(line, i), Token::Value),
                b if is_word(b) => {
                    let end = word_end(line, i);
                    let known = matches!(&line[i..end], b"true" | b"false" | b"null");
                    (end, if known { Token::Keyword } else { Token::Plain })
                }
                _ => (i + 1, Token::Plain),
            };
            self.put(i, token);
            i = end;
        }
    }

    fn graphql(&mut self, line: &[u8], at: usize) {
        let mut i = at;
        while i < line.len() {
            let (end, token) = match line[i] {
                b'#' => (line.len(), Token::Comment),
                b'"' => (string_end(line, i), Token::Quoted),
                b'0'..=b'9' => (number_end(line, i), Token::Value),
                b'$' | b'@' => (word_end(line, i + 1), Token::Name),
                b if is_word(b) => {
                    let end = word_end(line, i);
                    let known = GRAPHQL_WORDS.iter().any(|w| w.as_bytes() == &line[i..end]);
                    (end, if known { Token::Keyword } else { Token::Plain })
                }
                _ => (i + 1, Token::Plain),
            };
            self.put(i, token);
            i = end;
        }
    }

    /// Go on with a comment that ends in `close`; where it ends, or `None`
    /// when it runs past `end`.
    fn comment(&mut self, line: &str, at: usize, end: usize, close: &str) -> Option<usize> {
        self.put(at, Token::Comment);
        match line.get(at..end).and_then(|rest| rest.find(close)) {
            Some(i) => {
                self.within = Within::Nothing;
                Some(at + i + close.len())
            }
            None => {
                self.within = Within::Comment;
                None
            }
        }
    }

    /// Go on with template strings; where the outermost ends or its `${`
    /// begins an expression, or the line's end.
    fn template(&mut self, line: &[u8], at: usize) -> usize {
        let mut i = at;
        while i < line.len() {
            let Within::Template(open) = &mut self.within else {
                return i;
            };
            match line[i] {
                b'\\' => i += 1,
                b'`' => {
                    open.pop();
                    if open.is_empty() {
                        self.within = Within::Nothing;
                    }
                    self.after_value = true;
                    return i + 1;
                }
                b'$' if line.get(i + 1) == Some(&b'{') => {
                    if let Some(top) = open.last_mut() {
                        *top = Some(0);
                    }
                    self.after_value = false;
                    return i + 2;
                }
                _ => {}
            }
            i += 1;
        }
        line.len()
    }

    fn script(&mut self, text: &str, at: usize) {
        let line = text.as_bytes();
        let mut i = at;
        while i < line.len() {
            if self.within == Within::Comment {
                match self.comment(text, i, line.len(), "*/") {
                    Some(end) => i = end,
                    None => return,
                }
                continue;
            }
            if matches!(&self.within, Within::Template(open) if open.last() == Some(&None)) {
                self.put(i, Token::Quoted);
                i = self.template(line, i);
                continue;
            }
            let b = line[i];
            let (end, token) = match b {
                b'/' if line.get(i + 1) == Some(&b'*') => {
                    self.put(i, Token::Comment);
                    self.within = Within::Comment;
                    i += 2;
                    if i >= line.len() {
                        return;
                    }
                    continue;
                }
                b'/' if line.get(i + 1) == Some(&b'/') => (line.len(), Token::Comment),
                b'/' if !self.after_value => match regex_end(line, i) {
                    Some(end) => {
                        self.after_value = true;
                        (end, Token::Quoted)
                    }
                    None => (i + 1, Token::Plain),
                },
                b'"' | b'\'' => {
                    self.after_value = true;
                    let end = string_end(line, i);
                    let named = std::mem::take(&mut self.member) && line.get(end) == Some(&b':');
                    (end, if named { Token::Name } else { Token::Quoted })
                }
                b'`' => {
                    self.put(i, Token::Quoted);
                    match &mut self.within {
                        Within::Template(open) => open.push(None),
                        within => *within = Within::Template(vec![None]),
                    }
                    i = self.template(line, i + 1);
                    continue;
                }
                b'0'..=b'9' => {
                    self.after_value = true;
                    (number_end(line, i), Token::Value)
                }
                _ if is_word(b) => {
                    let end = word_end(line, i);
                    let word = &text[i..end];
                    // `a.default` is a member, not the word.
                    let member = i > 0 && line[i - 1] == b'.';
                    let known = !member && SCRIPT_WORDS.binary_search(&word).is_ok();
                    self.after_value = !known || VALUE_WORDS.contains(&word);
                    (end, if known { Token::Keyword } else { Token::Plain })
                }
                _ => {
                    if let Within::Template(open) = &mut self.within
                        && let Some(Some(braces)) = open.last_mut()
                    {
                        match b {
                            b'{' => *braces += 1,
                            b'}' if *braces > 0 => *braces -= 1,
                            b'}' => {
                                // Back in the template's text.
                                if let Some(top) = open.last_mut() {
                                    *top = None;
                                }
                                self.put(i, Token::Plain);
                                i += 1;
                                continue;
                            }
                            _ => {}
                        }
                    }
                    if !b.is_ascii_whitespace() {
                        self.after_value = matches!(b, b')' | b']' | b'}');
                        self.member = matches!(b, b'{' | b',');
                    }
                    (i + 1, Token::Plain)
                }
            };
            self.put(i, token);
            i = end;
        }
    }

    fn style(&mut self, text: &str, at: usize) {
        let line = text.as_bytes();
        let mut i = at;
        // Up to where the line is known to hold a selector.
        let mut selector = 0;
        while i < line.len() {
            if self.within == Within::Comment {
                match self.comment(text, i, line.len(), "*/") {
                    Some(end) => i = end,
                    None => return,
                }
                continue;
            }
            let (end, token) = match line[i] {
                b'/' if line.get(i + 1) == Some(&b'*') => {
                    self.put(i, Token::Comment);
                    self.within = Within::Comment;
                    i += 2;
                    if i >= line.len() {
                        return;
                    }
                    continue;
                }
                b'"' | b'\'' => (string_end(line, i), Token::Quoted),
                b'{' => {
                    self.blocks += 1;
                    self.declared = false;
                    (i + 1, Token::Plain)
                }
                b'}' => {
                    self.blocks = self.blocks.saturating_sub(1);
                    self.declared = false;
                    (i + 1, Token::Plain)
                }
                b';' => {
                    self.declared = false;
                    (i + 1, Token::Plain)
                }
                b'@' => {
                    self.declared = true;
                    (word_end(line, i + 1), Token::Keyword)
                }
                b if b.is_ascii_whitespace() => {
                    i += 1;
                    continue;
                }
                _ if self.declared => {
                    // A value, up to what ends it.
                    let end = value_end(line, i);
                    (end, Token::Value)
                }
                _ => {
                    if i >= selector {
                        // A block opens before the statement ends: a selector.
                        let stop = line[i..]
                            .iter()
                            .position(|b| matches!(b, b'{' | b'}' | b';'))
                            .map_or(line.len(), |n| i + n);
                        let opens = line.get(stop) == Some(&b'{');
                        if opens || self.blocks == 0 {
                            selector = stop.max(i + 1);
                        }
                    }
                    if i < selector {
                        (i + 1, Token::Tag)
                    } else if line[i] == b':' {
                        self.declared = true;
                        (i + 1, Token::Plain)
                    } else {
                        (i + 1, Token::Name)
                    }
                }
            };
            self.put(i, token);
            i = end.max(i + 1);
        }
    }

    /// XML and HTML, with the scripts and styles of a page.
    fn markup(&mut self, line: &str, at: usize) {
        let bytes = line.as_bytes();
        let mut i = at;
        while i < bytes.len() {
            if let Some((name, kind)) = self.element {
                let end = closing_tag(bytes, i, name);
                self.read(kind, line, i, end.unwrap_or(bytes.len()));
                let Some(end) = end else { return };
                self.element = None;
                self.within = Within::Nothing;
                i = end;
            }
            match self.within.clone() {
                Within::Comment => match self.comment(line, i, line.len(), "-->") {
                    Some(end) => i = end,
                    None => return,
                },
                Within::Declaration => {
                    self.put(i, Token::Keyword);
                    match find(line, i, ">") {
                        Some(end) => {
                            self.within = Within::Nothing;
                            i = end + 1;
                        }
                        None => return,
                    }
                }
                Within::Tag { quote, value } => i = self.tag(bytes, i, quote, value),
                Within::Nothing | Within::Template(_) => {
                    let Some(open) = find(line, i, "<") else {
                        self.put(i, Token::Plain);
                        return;
                    };
                    if open > i {
                        self.put(i, Token::Plain);
                    }
                    i = self.open(line, open);
                }
            }
        }
    }

    /// Read the `<` at `at` and the name after it.
    fn open(&mut self, line: &str, at: usize) -> usize {
        let rest = &line[at..];
        if rest.starts_with("<!--") {
            self.put(at, Token::Comment);
            self.within = Within::Comment;
            return at + 4;
        }
        if rest.starts_with("<![CDATA[") {
            self.put(at, Token::Keyword);
            return at + 9;
        }
        if rest.starts_with("<!") || rest.starts_with("<?") {
            self.put(at, Token::Keyword);
            self.within = Within::Declaration;
            return at + 2;
        }
        let from = at + if rest.starts_with("</") { 2 } else { 1 };
        let name = rest[from - at..]
            .bytes()
            .take_while(|b| is_word(*b) || matches!(b, b':' | b'-' | b'.'))
            .count();
        if name == 0 {
            self.put(at, Token::Plain);
            return at + 1;
        }
        self.put(at, Token::Tag);
        self.within = Within::Tag {
            quote: None,
            value: false,
        };
        let tag = &line[from..from + name];
        self.opening = None;
        if self.kind == BodyKind::Html && from == at + 1 {
            if tag.eq_ignore_ascii_case("script") {
                let end = rest.find('>').map_or(line.len(), |i| at + i);
                let data = line[from..end].to_ascii_lowercase().contains("json");
                let kind = if data {
                    BodyKind::Json
                } else {
                    BodyKind::JavaScript
                };
                self.opening = Some(("script", kind));
            } else if tag.eq_ignore_ascii_case("style") {
                self.opening = Some(("style", BodyKind::Css));
            }
        }
        from + name
    }

    /// Go on in a tag, up to its end or the line's.
    fn tag(&mut self, line: &[u8], at: usize, quote: Option<u8>, value: bool) -> usize {
        let (mut quote, mut value) = (quote, value);
        let mut i = at;
        while i < line.len() {
            let b = line[i];
            if let Some(q) = quote {
                self.put(i, Token::Quoted);
                if b == q {
                    quote = None;
                    value = false;
                }
                i += 1;
                continue;
            }
            match b {
                b'>' => {
                    self.put(i, Token::Tag);
                    self.within = Within::Nothing;
                    let empty = i > 0 && line[i - 1] == b'/';
                    self.element = self.opening.take().filter(|_| !empty);
                    if self.element.is_some() {
                        self.after_value = false;
                        self.blocks = 0;
                        self.declared = false;
                    }
                    return i + 1;
                }
                b'"' | b'\'' if value => {
                    self.put(i, Token::Quoted);
                    quote = Some(b);
                }
                b'=' => {
                    self.put(i, Token::Plain);
                    value = true;
                }
                b'/' if !value => self.put(i, Token::Tag),
                _ if b.is_ascii_whitespace() => {
                    // White space ends an unquoted value that has begun.
                    if value && i > 0 && line[i - 1] != b'=' && !line[i - 1].is_ascii_whitespace() {
                        value = false;
                    }
                }
                _ => self.put(i, if value { Token::Quoted } else { Token::Name }),
            }
            i += 1;
        }
        self.within = Within::Tag { quote, value };
        line.len()
    }

    /// A line of an event stream; its data can be JSON on lines of its own.
    fn event(&mut self, line: &str, at: usize) {
        if line.starts_with(':') {
            self.put(at, Token::Comment);
            return;
        }
        let field = ["data", "event", "id", "retry"].iter().find(|f| {
            line.strip_prefix(**f)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'))
        });
        let bytes = line.as_bytes();
        match field {
            Some(name) => {
                self.put(0, Token::Keyword);
                self.put(name.len(), Token::Plain);
                let value = (name.len() + 1).min(line.len());
                if *name == "data" {
                    self.json(bytes, value);
                } else {
                    self.put(value, Token::Value);
                }
            }
            None => self.json(bytes, at),
        }
    }

    fn multipart(&mut self, line: &str) {
        let solid = line.trim_end();
        if self.delimiter.is_none() && solid.starts_with("--") {
            self.delimiter = Some(solid.to_owned());
        }
        if let Some(delimiter) = &self.delimiter
            && solid
                .strip_prefix(delimiter.as_str())
                .is_some_and(|rest| rest.is_empty() || rest == "--")
        {
            self.put(0, Token::Comment);
            self.part = Some(Part::Head(None));
            self.restart();
            return;
        }
        match self.part {
            None => {}
            Some(Part::Head(kind)) => {
                if solid.is_empty() {
                    self.part = Some(kind.map_or(Part::Start, Part::Body));
                } else if let Some((name, value)) = line.split_once(':') {
                    if name.trim().eq_ignore_ascii_case("content-type") {
                        self.part = Some(Part::Head(Some(BodyKind::of(Some(value), ""))));
                    }
                    self.put(0, Token::Name);
                    self.put(name.len(), Token::Plain);
                    let bytes = line.as_bytes();
                    let mut i = name.len();
                    while i < bytes.len() {
                        let quoted = bytes[i] == b'"';
                        self.put(i, if quoted { Token::Quoted } else { Token::Plain });
                        i = if quoted { string_end(bytes, i) } else { i + 1 };
                    }
                }
            }
            Some(Part::Start) => {
                let kind = BodyKind::of(None, line);
                self.part = Some(Part::Body(kind));
                self.part_line(kind, line);
            }
            Some(Part::Body(kind)) => self.part_line(kind, line),
        }
    }

    fn part_line(&mut self, kind: BodyKind, line: &str) {
        // A multipart body in a part keeps its own delimiters; leave it plain.
        if kind != BodyKind::Multipart {
            self.read(kind, line, 0, line.len());
        }
    }

    /// Forget where the last part ended.
    fn restart(&mut self) {
        self.within = Within::Nothing;
        self.element = None;
        self.opening = None;
        self.blocks = 0;
        self.declared = false;
        self.after_value = false;
        self.member = false;
    }
}

/// The end of the regular expression starting at `at`; `None` when the line
/// holds no end near enough to be one.
fn regex_end(line: &[u8], at: usize) -> Option<usize> {
    const FARTHEST: usize = 1024;
    let mut class = false;
    let mut i = at + 1;
    while i < line.len().min(at + FARTHEST) {
        match line[i] {
            b'\\' => i += 1,
            b'[' => class = true,
            b']' => class = false,
            b'/' if !class => return Some(word_end(line, i + 1)),
            _ => {}
        }
        i += 1;
    }
    None
}

/// The end of a piece of a property's value, brackets included.
fn value_end(line: &[u8], at: usize) -> usize {
    let mut depth = 0u32;
    let mut i = at;
    while i < line.len() {
        match line[i] {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b'"' | b'\'' | b'{' | b'}' => break,
            b'/' if depth == 0 && line.get(i + 1) == Some(&b'*') => break,
            b';' if depth == 0 => break,
            _ => {}
        }
        i += 1;
    }
    i
}

/// Where `</name` starts in `line` at or after `at`, in either case.
fn closing_tag(line: &[u8], at: usize, name: &str) -> Option<usize> {
    line[at..]
        .windows(name.len() + 2)
        .position(|w| w.starts_with(b"</") && w[2..].eq_ignore_ascii_case(name.as_bytes()))
        .map(|i| at + i)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each piece of the lines of a message with this type and body, marked
    /// with the first letter of its token; plain text is not marked.
    fn marked(media: &str, body: &str) -> Vec<String> {
        let media = format!("Content-Type: {media}");
        let mut lines = vec![(LineKind::First, "HTTP/1.1 200 OK")];
        if media.len() > 14 {
            lines.push((LineKind::Header, media.as_str()));
        }
        lines.push((LineKind::Body, ""));
        let skip = lines.len();
        lines.extend(body.split('\n').map(|l| (LineKind::Body, l)));
        let tokens = Tokens::of(message_kind(lines.iter().copied()), lines.iter().copied());
        (skip..lines.len())
            .map(|n| marked_line(&tokens, n, lines[n].1))
            .collect()
    }

    fn marked_line(tokens: &Tokens, n: usize, line: &str) -> String {
        let from = tokens.lines[n] as usize;
        let to = tokens.lines[n + 1] as usize;
        let mut out = String::new();
        let starts = &tokens.starts[from..to];
        out.push_str(&line[..starts.first().map_or(line.len(), |s| s.at())]);
        for (i, start) in starts.iter().enumerate() {
            let end = starts.get(i + 1).map_or(line.len(), |s| s.at());
            let text = &line[start.at()..end];
            match start.token() {
                Token::Plain => out.push_str(text),
                token => {
                    let mark = format!("{token:?}").to_lowercase();
                    out.push_str(&format!("{}‹{text}›", &mark[..1]));
                }
            }
        }
        out
    }

    #[test]
    fn json_names_strings_numbers_and_words() {
        assert_eq!(
            marked(
                "application/json",
                r#"{"é": "a\"b", "n":[-1.5e+3,true], "cut"#
            ),
            [r#"{n‹"é"›: q‹"a\"b"›, n‹"n"›:[v‹-1.5e+3›,k‹true›], q‹"cut›"#]
        );
        // JSON lines, and JSON without a type.
        assert_eq!(
            marked("", "{\"a\":1}\n{\"a\":null}"),
            ["{n‹\"a\"›:v‹1›}", "{n‹\"a\"›:k‹null›}"]
        );
    }

    #[test]
    fn a_page_with_its_script_and_style() {
        assert_eq!(
            marked(
                "text/html",
                "<!DOCTYPE html><!-- a\nb --><p class=\"x>y\" id=z hidden>1 < 2</p>\n<style>a:b{c:d}</style><script async>if(a){b=\"</b>\"}\n// c\n</SCRIPT><br/>"
            ),
            [
                "k‹<!DOCTYPE html>›c‹<!-- a›",
                "c‹b -->›t‹<p ›n‹class›=q‹\"x>y\" ›n‹id›=q‹z ›n‹hidden›t‹>›1 < 2t‹</p>›",
                "t‹<style>a:b›{n‹c›:v‹d›}t‹</style><script ›n‹async›t‹>›k‹if›(a){b=q‹\"</b>\"›}",
                "c‹// c›",
                "t‹</SCRIPT><br/>›"
            ]
        );
    }

    #[test]
    fn xml_goes_on_over_lines() {
        assert_eq!(
            marked(
                "application/xml",
                "<?xml version=\"1.0\"?><a:b\n x='1\n2'><![CDATA[<c>]]></a:b>"
            ),
            [
                "k‹<?xml version=\"1.0\"?>›t‹<a:b›",
                " n‹x›=q‹'1›",
                "q‹2'›t‹>›k‹<![CDATA[›t‹<c>›]]>t‹</a:b>›"
            ]
        );
    }

    #[test]
    fn a_script_with_its_strings_comments_and_regular_expressions() {
        assert_eq!(
            marked(
                "text/javascript",
                "var a = 1/b/2, r = /[/\"]/g; /* c\nd */ return `x${{y:`z`}.y + 'q'}\nw` / 0x1f\na.default(this/2)"
            ),
            [
                "k‹var› a = v‹1›/b/v‹2›, r = q‹/[/\"]/g›; c‹/* c›",
                "c‹d */› k‹return› q‹`x${›{y:q‹`z`›}.y + q‹'q'›}",
                "q‹w`› / v‹0x1f›",
                "a.default(k‹this›/v‹2›)"
            ]
        );
        // Names of members, as JSON in a call has them, but not of a case.
        assert_eq!(
            marked(
                "text/javascript",
                "cb({\"a\":\"b\",\n'c':a?\"d\":1});case\"e\":f(1,\"g\")"
            ),
            [
                "cb({n‹\"a\"›:q‹\"b\"›,",
                "n‹'c'›:a?q‹\"d\"›:v‹1›});k‹case›q‹\"e\"›:f(v‹1›,q‹\"g\"›)"
            ]
        );
    }

    #[test]
    fn a_style_with_nested_rules() {
        assert_eq!(
            marked(
                "text/css",
                "@media (a:b){.x>y:hover{color:red;b:url(data:;c) \"d\"}/* e\n*/}\n.z\n{\n  margin: 0 1px;\n}"
            ),
            [
                "k‹@media ›v‹(a:b)›{t‹.x>y:hover›{n‹color›:v‹red›;n‹b›:v‹url(data:;c) ›q‹\"d\"›}c‹/* e›",
                "c‹*/›}",
                "t‹.z›",
                "{",
                "  n‹margin›: v‹0 1px›;",
                "}"
            ]
        );
    }

    #[test]
    fn forms_events_and_parts() {
        assert_eq!(
            marked("application/x-www-form-urlencoded", "a=1&b=2=3&c"),
            ["n‹a›=v‹1›&n‹b›=v‹2=3›&n‹c›"]
        );
        assert_eq!(
            marked(
                "text/event-stream",
                ": hi\nevent: add\ndata: {\"a\":1}\n  \"b\": 2"
            ),
            [
                "c‹: hi›",
                "k‹event›:v‹ add›",
                "k‹data›: {n‹\"a\"›:v‹1›}",
                "  n‹\"b\"›: v‹2›"
            ]
        );
        assert_eq!(
            marked(
                "multipart/form-data; boundary=x",
                "--x\nContent-Disposition: form-data; name=\"a\"\n\n{\"b\":1}\n--x\nContent-Type: text/plain\n\n1\n--x--"
            ),
            [
                "c‹--x›",
                "n‹Content-Disposition›: form-data; name=q‹\"a\"›",
                "",
                "{n‹\"b\"›:v‹1›}",
                "c‹--x›",
                "n‹Content-Type›: text/plain",
                "",
                "1",
                "c‹--x--›"
            ]
        );
        assert_eq!(
            marked(
                "application/graphql",
                "query Q($a: Int) { b(c: \"d\") } # e"
            ),
            ["k‹query› Q(n‹$a›: Int) { b(c: q‹\"d\"›) } c‹# e›"]
        );
    }

    #[test]
    fn the_query_of_a_request_line() {
        let line = "GET /a?b=1&c HTTP/1.1";
        let tokens = Tokens::of(BodyKind::Text, [(LineKind::First, line)].into_iter());
        assert_eq!(
            marked_line(&tokens, 0, line),
            "GET /a?n‹b›=v‹1›&n‹c› HTTP/1.1"
        );
    }

    #[test]
    fn other_text_stays_plain() {
        for text in ["[INFO] 12 \"x\"", "a=1&b=2", "if (a) return 1"] {
            assert_eq!(marked("text/plain", text), [text]);
        }
    }

    /// Spans of part of a line start at that part.
    #[test]
    fn the_colours_of_part_of_a_line() {
        let line = "{\"ab\":12}";
        let tokens = Tokens::of(BodyKind::Json, [(LineKind::Body, line)].into_iter());
        let ec = crate::theme::palette_editor_colours();
        assert_eq!(
            tokens.spans(0, (2, 7), &ec, ec.text),
            [
                (0, 3, ec.param_name),
                (3, 4, ec.text),
                (4, 5, ec.param_value)
            ]
        );
        // Text before the first token, and a line that is not there.
        let line = "GET /?b";
        let tokens = Tokens::of(BodyKind::Text, [(LineKind::First, line)].into_iter());
        assert_eq!(
            tokens.spans(0, (1, 7), &ec, ec.first_line),
            [(0, 5, ec.first_line), (5, 6, ec.param_name)]
        );
        assert_eq!(tokens.spans(5, (0, 1), &ec, ec.text), [(0, 1, ec.text)]);
        assert_eq!(tokens.spans(0, (2, 2), &ec, ec.text), []);
    }

    /// Any text, cut or broken, is read to its end in time with its size, and
    /// colours change only between characters.
    #[test]
    fn broken_bodies_are_read_to_their_end() {
        let started = std::time::Instant::now();
        let pieces = [
            "<", "<a ", "\"", "'", "`${", "/", "/*", "é", "{", "a:", "</script", "<script>", "=/[",
            "&", "\\", "${`", "<!--", "@",
        ];
        for media in [
            "application/json",
            "text/html",
            "application/xml",
            "text/javascript",
            "text/css",
            "text/event-stream",
            "multipart/mixed",
            "application/graphql",
            "application/x-www-form-urlencoded",
        ] {
            for piece in pieces {
                let line = piece.repeat((1 << 14) / piece.len());
                marked(media, &line);
                marked(media, &format!("--{piece}é{}\n{line}", pieces.concat()));
            }
        }
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }
}
