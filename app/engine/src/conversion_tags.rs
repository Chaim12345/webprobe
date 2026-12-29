//! Conversion tags: `<@base64-encode>text</@base64-encode>` in a Repeater or
//! Intruder request is replaced by the converted text when the request is
//! sent (docs/CONVERSION-TAGS.md has the syntax). A tag is a Decoder
//! operation under the Decoder's own name, so the two never drift apart; or
//! one of the tags with arguments (`webprobe_codec::arg_ops`: keyed hashes,
//! encryption, text operations); or a tag the user defined from other tags.
//! A user's tag is data, never a program: see [`CustomTag`].
//!
//! The upper half is pure: parse, then expand innermost first, with bounded
//! depth, output and work. The lower half is the one hook the Repeater and Intruder
//! sends call. It does nothing unless that tool's switch is on, and only
//! these two tools call it: a proxied or scanned message is never read for
//! tags.

use std::borrow::Cow;
use std::ops::Range;
use std::sync::Arc;

use webprobe_codec::arg_ops as ops;
use webprobe_codec::decoder_ops::{self, DecodeError, Op};
use webprobe_intruder::intruder::Template;
use webprobe_support::sync::Mutex;
use webprobe_support::util;

use crate::net::Shared;

mod rules;
pub use rules::{RuleTags, install, marked_template, rule_tags, session_value};

pub use crate::conversion_tag_defs::CustomTag;

/// The deepest nesting of tags, and of the user's tags in one another.
pub const MAX_DEPTH: usize = 16;
/// The most bytes all the tags of one request may produce together, inner
/// results included: a few nested encodings grow without this.
pub const MAX_CONVERTED: usize = ops::MAX_OUTPUT;
/// The most tags one request may convert, those inside the user's own tags
/// counted each time they run.
pub const MAX_STEPS: usize = 10_000;
/// What a Logger row, a history entry or a status line says of a request
/// whose tags were expanded.
pub use crate::net::TAGS_EXPANDED_NOTE as MARK;

/// Where in the message a problem is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct At {
    pub offset: usize,
    pub line: usize,
    pub column: usize,
}

impl At {
    fn of(input: &[u8], offset: usize) -> At {
        let before = &input[..offset.min(input.len())];
        let line_start = before
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0, |i| i + 1);
        At {
            offset,
            line: before.iter().filter(|b| **b == b'\n').count() + 1,
            // Characters, not bytes: UTF-8 continuation bytes do not count.
            column: before[line_start..]
                .iter()
                .filter(|b| (**b & 0xC0) != 0x80)
                .count()
                + 1,
        }
    }
}

impl std::fmt::Display for At {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}, column {}", self.line, self.column)
    }
}

/// Why the tags of a message cannot be expanded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TagError {
    #[error("unknown conversion tag <@{name}> at {at}")]
    Unknown { name: String, at: At },
    #[error("conversion tag <@{name}> at {at} is never closed")]
    Unclosed { name: String, at: At },
    #[error("</@{name}> at {at} closes a conversion tag that is not open")]
    Unopened { name: String, at: At },
    #[error("</@{name}> at {at} does not match <@{open}> at {open_at}")]
    Mismatched {
        name: String,
        at: At,
        open: String,
        open_at: At,
    },
    #[error("the conversion tag at {at} is missing its \">\"")]
    Unfinished { at: At },
    #[error("conversion tag <@{name}> at {at} takes no argument")]
    Argument { name: String, at: At },
    #[error("the arguments of conversion tag <@{name}> at {at} cannot be read: {reason}")]
    Arguments {
        name: String,
        at: At,
        reason: String,
    },
    #[error("the conversion tags at {at} take more than {max} steps", max = MAX_STEPS)]
    TooMuchWork { at: At },
    #[error("conversion tags at {at} are nested more than {max} deep", max = MAX_DEPTH)]
    TooDeep { at: At },
    #[error("the text converted at {at} is over the {max} MiB limit", max = MAX_CONVERTED >> 20)]
    TooLarge { at: At },
    #[error("conversion tag <@{name}> at {at} failed: {reason}")]
    Failed {
        name: String,
        at: At,
        reason: String,
    },
}

/// What a tag does with its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A Decoder operation.
    Decoder(Op),
    /// A tag with arguments: an index into [`ops::BUILT_IN`].
    BuiltIn(usize),
    /// A tag the user defined: an index into the [`Library`].
    Custom(usize),
}

/// An argument as it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Arg {
    Literal(Vec<u8>),
    /// In the body of a custom tag: the tag's own argument of this number.
    Param(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Text(Range<usize>),
    /// In the body of a custom tag: the text between its tags.
    Input,
    /// In the body of a custom tag: its argument of this number.
    Param(usize),
    Open {
        kind: Kind,
        args: Vec<Arg>,
        name: Range<usize>,
        offset: usize,
    },
    Close,
}

/// A message whose tags are well formed.
pub struct Tagged<'a> {
    input: &'a [u8],
    library: &'a Library,
    pieces: Vec<Piece>,
    /// A tag or an escape was found: the expansion differs from the input.
    changes: bool,
}

/// The length of the tag opening or closing marker at the start of `rest`,
/// and whether it closes.
fn marker(rest: &[u8]) -> Option<(usize, bool)> {
    if rest.starts_with(b"</@") {
        Some((3, true))
    } else if rest.starts_with(b"<@") {
        Some((2, false))
    } else {
        None
    }
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.' | b'/')
}

fn text_of(input: &[u8], range: Range<usize>) -> String {
    String::from_utf8_lossy(&input[range]).into_owned()
}

/// What a name means: one of the user's tags, a Decoder operation or a tag
/// with arguments. A user's tag cannot have a built-in name; one that has it
/// all the same (an older project, made before that tag was built in) is
/// refused with that reason, and not quietly taken for the other.
fn kind_of(name: &str, library: &Library) -> Option<Kind> {
    library
        .find(name)
        .map(Kind::Custom)
        .or_else(|| decoder_ops::parse_op(name).map(Kind::Decoder))
        .or_else(|| ops::find(name).map(Kind::BuiltIn))
}

fn is_bare_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'_' | b'.' | b':' | b'/' | b'+' | b'=' | b'%' | b'~' | b'*' | b'!' | b'@'
        )
}

/// A parameter name at the start of `rest`: letters, digits and `_`.
fn word_len(rest: &[u8]) -> usize {
    rest.iter()
        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
        .count()
}

/// The arguments written from `input[from]`, which is the byte after the
/// opening bracket, and the index after the closing one. `params` are the
/// parameter names of the custom tag whose body this is.
fn arguments(
    input: &[u8],
    from: usize,
    params: Option<&[String]>,
) -> Result<(Vec<Arg>, usize), DecodeError> {
    let mut args = Vec::new();
    let mut i = from;
    let spaces = |mut i: usize| {
        while input.get(i).is_some_and(|b| matches!(b, b' ' | b'\t')) {
            i += 1;
        }
        i
    };
    i = spaces(i);
    if input.get(i) == Some(&b')') {
        return Ok((args, i + 1));
    }
    loop {
        i = spaces(i);
        match input.get(i).copied() {
            Some(quote @ (b'\'' | b'"')) => {
                let mut value = Vec::new();
                i += 1;
                loop {
                    match input.get(i).copied() {
                        None | Some(b'\r' | b'\n') => {
                            return Err("a quoted argument is not closed".into());
                        }
                        Some(b) if b == quote => break,
                        Some(b'\\') => {
                            let escaped = match input.get(i + 1).copied() {
                                Some(b'n') => b'\n',
                                Some(b'r') => b'\r',
                                Some(b't') => b'\t',
                                Some(b'0') => 0,
                                Some(c @ (b'\\' | b'\'' | b'"')) => c,
                                Some(b'x') => {
                                    let hex = input
                                        .get(i + 2..i + 4)
                                        .and_then(|h| std::str::from_utf8(h).ok())
                                        .and_then(|h| u8::from_str_radix(h, 16).ok())
                                        .ok_or("\\x needs two hex digits")?;
                                    i += 2;
                                    hex
                                }
                                _ => return Err(
                                    "a backslash in an argument is followed by \\, a quote, n, r, t, 0 or xHH"
                                        .into(),
                                ),
                            };
                            value.push(escaped);
                            i += 2;
                        }
                        Some(b) => {
                            value.push(b);
                            i += 1;
                        }
                    }
                }
                i += 1;
                args.push(Arg::Literal(value));
            }
            Some(b'$') if params.is_some() => {
                let len = word_len(&input[i + 1..]);
                let name = text_of(input, i + 1..i + 1 + len);
                let at = params
                    .and_then(|p| p.iter().position(|n| *n == name))
                    .ok_or_else(|| format!("${name} is not a parameter of this tag"))?;
                args.push(Arg::Param(at));
                i += 1 + len;
            }
            Some(b) if is_bare_byte(b) => {
                let len = input[i..].iter().take_while(|b| is_bare_byte(**b)).count();
                args.push(Arg::Literal(input[i..i + len].to_vec()));
                i += len;
            }
            _ => return Err("an argument is a quoted text or a word without spaces".into()),
        }
        i = spaces(i);
        match input.get(i) {
            Some(b',') => i += 1,
            Some(b')') => return Ok((args, i + 1)),
            _ => return Err("arguments are separated by commas and end with \")\"".into()),
        }
    }
}

/// How many arguments a tag takes, in words.
fn takes(kind: Kind, library: &Library) -> (usize, usize) {
    match kind {
        Kind::Decoder(_) => (0, 0),
        Kind::BuiltIn(i) => (ops::BUILT_IN[i].min, ops::BUILT_IN[i].max),
        Kind::Custom(i) => {
            let n = library.tags[i].params.len();
            (n, n)
        }
    }
}

fn count_words(min: usize, max: usize) -> String {
    let plural = |n: usize| if n == 1 { "argument" } else { "arguments" };
    match (min, max) {
        (0, 0) => "no argument".to_string(),
        (a, b) if a == b => format!("{a} {}", plural(a)),
        (a, b) => format!("{a} to {b} arguments"),
    }
}

/// The pieces of `input`, and whether a tag or an escape was found.
/// `params` is given for the body of a custom tag: there `$input` and
/// `$name` stand for the tag's text and arguments, and `$$` for a dollar.
fn pieces_of(
    input: &[u8],
    library: &Library,
    params: Option<&[String]>,
) -> Result<(Vec<Piece>, bool), TagError> {
    let mut pieces = Vec::new();
    let mut open: Vec<(Kind, Range<usize>, usize)> = Vec::new();
    let mut changes = false;
    // The start of the text not yet taken, and where to look next.
    let (mut start, mut i) = (0, 0);
    while i < input.len() {
        if input[i] == b'$'
            && let Some(params) = params
        {
            let rest = &input[i + 1..];
            let len = word_len(rest);
            let word = std::str::from_utf8(&rest[..len]).unwrap_or_default();
            let piece = if rest.first() == Some(&b'$') {
                // "$$": the first is text, the second is dropped.
                pieces.push(Piece::Text(start..i + 1));
                start = i + 2;
                i = start;
                changes = true;
                continue;
            } else if word == "input" {
                Some(Piece::Input)
            } else {
                params.iter().position(|p| p == word).map(Piece::Param)
            };
            if let Some(piece) = piece {
                pieces.push(Piece::Text(start..i));
                pieces.push(piece);
                start = i + 1 + len;
                i = start;
                changes = true;
                continue;
            }
        }
        let Some((len, closing)) = marker(&input[i..]) else {
            i += 1;
            continue;
        };
        let after = i + len;
        match input.get(after) {
            Some(b'@') => {
                pieces.push(Piece::Text(start..after));
                start = after + 1;
                i = start;
                changes = true;
                continue;
            }
            Some(c) if c.is_ascii_alphabetic() => {}
            _ => {
                i = after;
                continue;
            }
        }
        let mut end = after
            + input[after..]
                .iter()
                .take_while(|b| is_name_byte(**b))
                .count();
        let at = || At::of(input, i);
        let name_end = end;
        let name = || text_of(input, after..name_end);
        pieces.push(Piece::Text(start..i));
        if closing {
            if input.get(end) != Some(&b'>') {
                return Err(TagError::Unfinished { at: at() });
            }
            let Some((kind, open_name, open_offset)) = open.pop() else {
                return Err(TagError::Unopened {
                    name: name(),
                    at: at(),
                });
            };
            if kind_of(&name(), library) != Some(kind) {
                return Err(TagError::Mismatched {
                    name: name(),
                    at: at(),
                    open: text_of(input, open_name),
                    open_at: At::of(input, open_offset),
                });
            }
            pieces.push(Piece::Close);
        } else {
            let Some(kind) = kind_of(&name(), library) else {
                return Err(TagError::Unknown {
                    name: name(),
                    at: at(),
                });
            };
            let mut args = Vec::new();
            if input.get(end) == Some(&b'(') {
                if matches!(kind, Kind::Decoder(_)) {
                    return Err(TagError::Argument {
                        name: name(),
                        at: at(),
                    });
                }
                (args, end) =
                    arguments(input, end + 1, params).map_err(|reason| TagError::Arguments {
                        name: name(),
                        at: at(),
                        reason: reason.0,
                    })?;
            }
            if input.get(end) != Some(&b'>') {
                return Err(TagError::Unfinished { at: at() });
            }
            let (min, max) = takes(kind, library);
            if !(min..=max).contains(&args.len()) {
                return Err(TagError::Arguments {
                    name: name(),
                    at: at(),
                    reason: format!(
                        "it takes {}, and {} given",
                        count_words(min, max),
                        match args.len() {
                            0 => "none is".to_string(),
                            1 => "1 is".to_string(),
                            n => format!("{n} are"),
                        }
                    ),
                });
            }
            if open.len() == MAX_DEPTH {
                return Err(TagError::TooDeep { at: at() });
            }
            open.push((kind, after..name_end, i));
            pieces.push(Piece::Open {
                kind,
                args,
                name: after..name_end,
                offset: i,
            });
        }
        changes = true;
        start = end + 1;
        i = start;
    }
    if let Some((_, name, offset)) = open.pop() {
        return Err(TagError::Unclosed {
            name: text_of(input, name),
            at: At::of(input, offset),
        });
    }
    pieces.push(Piece::Text(start..input.len()));
    Ok((pieces, changes))
}

/// Read the tags of `input`, none of them the user's own. `<@` or `</@`
/// followed by a letter is a tag; followed by another `@` it is that text
/// itself, one `@` shorter; followed by anything else it is ordinary text.
pub fn parse(input: &[u8]) -> Result<Tagged<'_>, TagError> {
    static NONE: Library = Library::none();
    parse_with(input, &NONE)
}

/// [`parse`] with the user's tags of `library`.
pub fn parse_with<'a>(input: &'a [u8], library: &'a Library) -> Result<Tagged<'a>, TagError> {
    let (pieces, changes) = pieces_of(input, library, None)?;
    Ok(Tagged {
        input,
        library,
        pieces,
        changes,
    })
}

/// What one expansion may still use. Custom tags multiply work: a tag whose
/// body uses another ten times, and so on down, would otherwise run for as
/// long as its author liked.
#[derive(Debug, Default)]
pub struct Budget {
    converted: usize,
    steps: usize,
}

impl Budget {
    /// A budget of which nothing is used.
    pub fn new() -> Self {
        Self::default()
    }

    fn add(&mut self, bytes: usize) -> bool {
        self.converted = self.converted.saturating_add(bytes);
        self.converted <= MAX_CONVERTED
    }
}

/// The text and arguments of the custom tag whose body is being expanded.
struct Call<'a> {
    input: &'a [u8],
    args: &'a [Vec<u8>],
}

/// Writes one run of a template's plain text, with its blanks filled, to
/// the end of the given bytes ([`Tagged::expand_filled`]).
pub type Fill<'f> = dyn Fn(&[u8], &mut Vec<u8>) + 'f;

/// Expand `pieces` over `input`. `call` and `depth` are those of the custom
/// tag whose body `input` is. `fill` writes the plain text of a template;
/// a custom tag's body has none.
fn run(
    input: &[u8],
    pieces: &[Piece],
    library: &Library,
    call: Option<&Call<'_>>,
    depth: usize,
    budget: &mut Budget,
    fill: Option<&Fill<'_>>,
) -> Result<Vec<u8>, TagError> {
    let mut current = Vec::new();
    let mut outer: Vec<(Vec<u8>, usize)> = Vec::new();
    // Where the innermost open tag starts: where a limit is reported.
    let here = |outer: &[(Vec<u8>, usize)]| {
        let offset = outer.last().map_or(0, |(_, piece)| match &pieces[*piece] {
            Piece::Open { offset, .. } => *offset,
            _ => 0,
        });
        At::of(input, offset)
    };
    for (index, piece) in pieces.iter().enumerate() {
        match piece {
            Piece::Text(range) => match fill {
                Some(fill) => {
                    let before = current.len();
                    fill(&input[range.clone()], &mut current);
                    // What was filled in is not the user's text: it counts.
                    if !budget.add(current.len() - before) {
                        return Err(TagError::TooLarge { at: here(&outer) });
                    }
                }
                None => current.extend_from_slice(&input[range.clone()]),
            },
            Piece::Input | Piece::Param(_) => {
                let value = match (piece, call) {
                    (Piece::Input, Some(call)) => call.input,
                    (Piece::Param(i), Some(call)) => {
                        call.args.get(*i).map_or(&[][..], Vec::as_slice)
                    }
                    _ => &[],
                };
                if !budget.add(value.len()) {
                    return Err(TagError::TooLarge { at: here(&outer) });
                }
                current.extend_from_slice(value);
            }
            Piece::Open { .. } => outer.push((std::mem::take(&mut current), index)),
            Piece::Close => {
                // `pieces_of` pairs every Close with an Open.
                let Some((mut parent, opened)) = outer.pop() else {
                    continue;
                };
                let Piece::Open {
                    kind,
                    args,
                    name,
                    offset,
                } = &pieces[opened]
                else {
                    continue;
                };
                let at = At::of(input, *offset);
                budget.steps += 1;
                if budget.steps > MAX_STEPS {
                    return Err(TagError::TooMuchWork { at });
                }
                let args: Vec<Vec<u8>> = args
                    .iter()
                    .map(|a| match a {
                        Arg::Literal(v) => v.clone(),
                        Arg::Param(i) => call
                            .and_then(|c| c.args.get(*i))
                            .cloned()
                            .unwrap_or_default(),
                    })
                    .collect();
                let failed = |reason: String| TagError::Failed {
                    name: text_of(input, name.clone()),
                    at,
                    reason,
                };
                let out = match *kind {
                    Kind::Decoder(op) => {
                        decoder_ops::apply_bytes(op, &current).map_err(|e| failed(e.0))?
                    }
                    Kind::BuiltIn(i) => {
                        let args: Vec<&[u8]> = args.iter().map(Vec::as_slice).collect();
                        (ops::BUILT_IN[i].run)(&args, &current).map_err(|e| failed(e.0))?
                    }
                    Kind::Custom(i) => {
                        let tag = &library.tags[i];
                        if let Some(problem) = &tag.problem {
                            return Err(failed(format!(
                                "its definition cannot be used: {problem}"
                            )));
                        }
                        let body = &tag.pieces;
                        if depth == MAX_DEPTH {
                            return Err(TagError::TooDeep { at });
                        }
                        let call = Call {
                            input: &current,
                            args: &args,
                        };
                        run(
                            &tag.body,
                            body,
                            library,
                            Some(&call),
                            depth + 1,
                            budget,
                            None,
                        )
                        .map_err(|inner| match inner {
                            // A limit is the request's, wherever it was met.
                            TagError::TooLarge { .. } => TagError::TooLarge { at },
                            TagError::TooMuchWork { .. } => TagError::TooMuchWork { at },
                            TagError::TooDeep { .. } => TagError::TooDeep { at },
                            other => failed(format!("in its definition, {other}")),
                        })?
                    }
                };
                if !budget.add(out.len()) {
                    return Err(TagError::TooLarge { at });
                }
                parent.extend_from_slice(&out);
                current = parent;
            }
        }
    }
    Ok(current)
}

impl<'a> Tagged<'a> {
    /// The message with every tag converted, innermost first. Borrowed when
    /// it holds no tag and no escape.
    pub fn expand(&self) -> Result<Cow<'a, [u8]>, TagError> {
        if !self.changes {
            return Ok(Cow::Borrowed(self.input));
        }
        let mut budget = Budget {
            converted: 0,
            steps: 0,
        };
        run(
            self.input,
            &self.pieces,
            self.library,
            None,
            0,
            &mut budget,
            None,
        )
        .map(Cow::Owned)
    }

    /// Whether the message holds a tag: an escape alone is not one.
    pub fn has_tag(&self) -> bool {
        self.pieces
            .iter()
            .any(|piece| matches!(piece, Piece::Open { .. }))
    }

    /// [`expand`](Self::expand) of a template: text the user wrote with
    /// blanks for text from elsewhere (a regex group, a value a macro read
    /// from a response). `fill` is given each run of the template's plain
    /// text and writes it with its blanks filled.
    ///
    /// The tags were read before anything is filled in, and what `fill`
    /// writes is never read for tags: it is converted as it is. Arguments
    /// are not filled.
    ///
    /// A template is expanded many times, once for each place it goes to in
    /// a message: `budget` is theirs together, so that the size limit holds
    /// for all that one message has converted. The limit of steps is each
    /// expansion's own.
    pub fn expand_filled(&self, fill: &Fill<'_>, budget: &mut Budget) -> Result<Vec<u8>, TagError> {
        budget.steps = 0;
        run(
            self.input,
            &self.pieces,
            self.library,
            None,
            0,
            budget,
            Some(fill),
        )
    }
}

/// [`parse`] and [`Tagged::expand`] in one, without the user's own tags.
pub fn expand(input: &[u8]) -> Result<Cow<'_, [u8]>, TagError> {
    parse(input)?.expand()
}

/// [`expand`] with the user's tags of `library`.
pub fn expand_with<'a>(input: &'a [u8], library: &Library) -> Result<Cow<'a, [u8]>, TagError> {
    let (pieces, changes) = pieces_of(input, library, None)?;
    if !changes {
        return Ok(Cow::Borrowed(input));
    }
    let mut budget = Budget {
        converted: 0,
        steps: 0,
    };
    run(input, &pieces, library, None, 0, &mut budget, None).map(Cow::Owned)
}

// ---------- The user's own tags ----------

/// The most tags a user defines.
pub const MAX_CUSTOM_TAGS: usize = 200;
/// The most bytes of one definition.
pub const MAX_BODY: usize = 64 * 1024;
/// The most parameters of one tag.
pub const MAX_PARAMS: usize = 16;
/// The longest name of a tag or a parameter.
pub const MAX_NAME: usize = 64;

struct Defined {
    name: String,
    params: Vec<String>,
    body: Vec<u8>,
    /// The body's pieces.
    pieces: Vec<Piece>,
    /// Why the tag cannot be used, when that is so.
    problem: Option<String>,
}

/// The user's tags, read once and ready to expand.
#[derive(Default)]
pub struct Library {
    tags: Vec<Defined>,
}

fn is_word(text: &str) -> bool {
    text.len() <= MAX_NAME
        && text.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && word_len(text.as_bytes()) == text.len()
}

/// Why `tag` cannot be defined, whatever the other tags are.
fn shape_problem(tag: &CustomTag) -> Option<String> {
    let name = tag.name.as_str();
    if name.is_empty() {
        return Some("give the tag a name".into());
    }
    if name.len() > MAX_NAME
        || !name.as_bytes()[0].is_ascii_alphabetic()
        || !name.bytes().all(is_name_byte)
    {
        return Some(format!(
            "a tag name starts with a letter and holds letters, digits and - _ : . / (at most {MAX_NAME})"
        ));
    }
    if decoder_ops::parse_op(name).is_some() || ops::find(name).is_some() {
        return Some(format!("<@{name}> is a built-in tag"));
    }
    if tag.params.len() > MAX_PARAMS {
        return Some(format!("a tag takes at most {MAX_PARAMS} arguments"));
    }
    for (i, param) in tag.params.iter().enumerate() {
        if !is_word(param) || param == "input" {
            return Some(format!(
                "\"{param}\" cannot name an argument: use letters, digits and _, starting with a letter, and not \"input\""
            ));
        }
        if tag.params[..i].contains(param) {
            return Some(format!("two arguments are named {param}"));
        }
    }
    if tag.body.len() > MAX_BODY {
        return Some(format!("the definition is over {} KiB", MAX_BODY >> 10));
    }
    None
}

impl Library {
    /// No tags.
    pub const fn none() -> Library {
        Library { tags: Vec::new() }
    }

    /// The tags of `defined`. One that cannot be used (a bad name, a body
    /// that does not parse, a tag that uses itself) is kept with its reason:
    /// a request that uses it is refused with that reason, and the other
    /// tags work.
    pub fn new(defined: &[CustomTag]) -> Library {
        let mut library = Library::none();
        for (i, tag) in defined.iter().enumerate() {
            let problem = if i >= MAX_CUSTOM_TAGS {
                Some(format!("only the first {MAX_CUSTOM_TAGS} tags are used"))
            } else if library
                .tags
                .iter()
                .any(|t| t.name.eq_ignore_ascii_case(&tag.name))
            {
                Some(format!("<@{}> is defined twice", tag.name))
            } else {
                shape_problem(tag)
            };
            library.tags.push(Defined {
                name: tag.name.clone(),
                params: tag.params.clone(),
                body: tag.body.clone().into_bytes(),
                pieces: Vec::new(),
                problem,
            });
        }
        // Bodies are read once every name is known: tags may use tags that
        // are defined after them.
        for i in 0..library.tags.len() {
            if library.tags[i].problem.is_some() {
                continue;
            }
            let tag = &library.tags[i];
            match pieces_of(&tag.body, &library, Some(&tag.params)) {
                Ok((pieces, _)) => library.tags[i].pieces = pieces,
                Err(e) => library.tags[i].problem = Some(e.to_string()),
            }
        }
        // Found for every tag before any is marked: marking one hides the
        // way round from the others on it.
        let circles: Vec<Option<String>> = (0..library.tags.len())
            .map(|i| library.returns_to(i))
            .collect();
        for (tag, through) in library.tags.iter_mut().zip(circles) {
            if let Some(through) = through {
                tag.pieces.clear();
                tag.problem = Some(format!("it uses itself{through}"));
            }
        }
        library
    }

    /// The custom tags the body of tag `i` uses.
    fn uses(&self, i: usize) -> Vec<usize> {
        self.tags[i]
            .pieces
            .iter()
            .filter_map(|p| match p {
                Piece::Open {
                    kind: Kind::Custom(j),
                    ..
                } => Some(*j),
                _ => None,
            })
            .collect()
    }

    /// When tag `start` uses itself, directly or through others: the words
    /// that say through which.
    fn returns_to(&self, start: usize) -> Option<String> {
        let mut seen = vec![false; self.tags.len()];
        let mut todo: Vec<(usize, Option<usize>)> =
            self.uses(start).into_iter().map(|j| (j, None)).collect();
        while let Some((at, first)) = todo.pop() {
            if at == start {
                return Some(match first {
                    Some(j) => format!(" through <@{}>", self.tags[j].name),
                    None => String::new(),
                });
            }
            if std::mem::replace(&mut seen[at], true) {
                continue;
            }
            todo.extend(self.uses(at).into_iter().map(|j| (j, first.or(Some(at)))));
        }
        None
    }

    fn find(&self, name: &str) -> Option<usize> {
        self.tags
            .iter()
            .position(|t| t.name.eq_ignore_ascii_case(name))
    }

    pub fn is_empty(&self) -> bool {
        self.tags.is_empty()
    }

    /// Why the tag of this name cannot be used, when that is so.
    pub fn problem(&self, name: &str) -> Option<&str> {
        self.tags[self.find(name)?].problem.as_deref()
    }

    /// The tags that cannot be used, each with its reason.
    pub fn problems(&self) -> Vec<(String, String)> {
        self.tags
            .iter()
            .filter_map(|t| Some((t.name.clone(), t.problem.clone()?)))
            .collect()
    }
}

/// How a use of `tag` is written around `text`: each argument as its name in
/// quotes, for the user to fill in.
pub fn wrap_custom(tag: &CustomTag, text: &str) -> String {
    let args: Vec<String> = tag.params.iter().map(|p| format!("'{p}'")).collect();
    wrap_named(&tag.name, &args.join(","), text)
}

/// `text` inside the tag `name` with the arguments `args` as written.
pub fn wrap_named(name: &str, args: &str, text: &str) -> String {
    if args.is_empty() {
        format!("<@{name}>{text}</@{name}>")
    } else {
        format!("<@{name}({args})>{text}</@{name}>")
    }
}

/// The tags with arguments: name, how a use is written, and what it does.
pub fn built_in() -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
    ops::BUILT_IN.iter().map(|b| (b.name, b.example, b.about))
}

/// Whether [`expand`] would read a tag or an escape in `input`.
pub fn has_tags(input: &[u8]) -> bool {
    (0..input.len()).any(|i| {
        marker(&input[i..]).is_some_and(|(len, _)| {
            input
                .get(i + len)
                .is_some_and(|c| *c == b'@' || c.is_ascii_alphabetic())
        })
    })
}

/// `text` written so that expanding it gives `text` back: for text that did
/// not come from the user (a payload, a redirection's Location).
pub fn escape(text: &[u8]) -> Cow<'_, [u8]> {
    if !(0..text.len()).any(|i| marker(&text[i..]).is_some()) {
        return Cow::Borrowed(text);
    }
    let mut out = Vec::with_capacity(text.len() + 8);
    let mut i = 0;
    while i < text.len() {
        match marker(&text[i..]) {
            Some((len, _)) => {
                out.extend_from_slice(&text[i..i + len]);
                out.push(b'@');
                i += len;
            }
            None => {
                out.push(text[i]);
                i += 1;
            }
        }
    }
    Cow::Owned(out)
}

/// The tag name of a Decoder operation.
pub use webprobe_codec::decoder_ops::op_name as name_of;

/// `text` inside the tag of `op`.
pub fn wrap(op: Op, text: &str) -> String {
    let name = name_of(op);
    format!("<@{name}>{text}</@{name}>")
}

// ---------- The send hook ----------

/// The places that expand tags, each with a switch of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagTool {
    Repeater,
    Intruder,
    /// The replacements of the match and replace rules: for requests,
    /// responses and WebSocket messages.
    MatchReplace,
    /// The values session rules set: a header, a cookie, a parameter.
    SessionRules,
}

/// The tool's "Expand conversion tags" project setting.
pub fn switched_on(shared: &Shared, tool: TagTool) -> bool {
    crate::tool_settings::with(shared, |settings| match tool {
        TagTool::Repeater => settings.repeater_expand_tags,
        TagTool::Intruder => settings.intruder_expand_tags,
        TagTool::MatchReplace => settings.match_replace_expand_tags,
        TagTool::SessionRules => settings.session_rules_expand_tags,
    })
}

/// The library last made, with the definitions it was made from.
#[derive(Default)]
pub struct Made {
    last: Mutex<Option<(Vec<CustomTag>, Arc<Library>)>>,
}

crate::net::tool_slot!(
    /// [`Made`] as a tool-state slot of `Shared`.
    LibrarySlot(Made)
);

/// The project's own tags, ready to expand. They are read again only when
/// the definitions changed: an Intruder attack asks once per request.
pub fn library(shared: &Shared) -> Arc<Library> {
    let slot: LibrarySlot = shared.tool_state.get_or_insert();
    let mut made = slot.last.lock();
    crate::tool_settings::with(shared, |settings| match &*made {
        Some((from, library)) if *from == settings.custom_tags => library.clone(),
        _ => {
            let library = Arc::new(Library::new(&settings.custom_tags));
            *made = Some((settings.custom_tags.clone(), library.clone()));
            library
        }
    })
}

/// Send preparation: `request` as `tool` puts it on the wire. `Cow::Owned`
/// means it was expanded (mark it); `Cow::Borrowed` means it goes as it is,
/// because the switch is off or there is no tag. With
/// `update_content_length`, the tool's usual restamping runs on an expanded
/// request.
pub fn prepare<'a>(
    shared: &Shared,
    tool: TagTool,
    request: &'a [u8],
    update_content_length: bool,
) -> Result<Cow<'a, [u8]>, TagError> {
    if !switched_on(shared, tool) {
        return Ok(Cow::Borrowed(request));
    }
    Ok(match expand_with(request, &library(shared))? {
        Cow::Owned(out) if update_content_length => Cow::Owned(util::update_content_length(&out)),
        out => out,
    })
}

/// The expanded request out of what [`prepare`] returned; None when the
/// request goes as it was.
pub fn changed(prepared: Cow<'_, [u8]>) -> Option<Vec<u8>> {
    match prepared {
        Cow::Owned(out) => Some(out),
        Cow::Borrowed(_) => None,
    }
}

/// An Intruder request with its payloads placed, ready for [`prepare`]. With
/// the switch on, payloads are escaped first: tags are only what the template
/// holds, and a payload inside one is converted as it is.
pub fn place_payloads(shared: &Shared, template: &Template, payloads: &[Option<&[u8]>]) -> Vec<u8> {
    if !switched_on(shared, TagTool::Intruder) {
        return template.render_bytes(payloads);
    }
    let escaped: Vec<Option<Cow<'_, [u8]>>> = payloads.iter().map(|p| p.map(escape)).collect();
    template.render_bytes(&escaped.iter().map(|p| p.as_deref()).collect::<Vec<_>>())
}

/// Before an attack starts: a template whose tags are malformed is refused.
pub fn check_template(shared: &Shared, template: &Template) -> Result<(), TagError> {
    if switched_on(shared, TagTool::Intruder) {
        let plain = template.render(&vec![None; template.positions()]);
        parse_with(plain.as_bytes(), &library(shared))?;
    }
    Ok(())
}

/// Mark history rows as holding an expanded request.
pub fn mark_history(shared: &Shared, ids: &[u64]) {
    for id in ids {
        shared.history.update(*id, |entry| {
            entry.note = Some(match entry.note.take() {
                Some(note) => format!("{note} | {MARK}"),
                None => MARK.to_string(),
            });
        });
    }
}

#[cfg(test)]
#[path = "conversion_tags_tests.rs"]
mod tests;
