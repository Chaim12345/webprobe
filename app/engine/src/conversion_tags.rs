//! Conversion tags: `<@base64-encode>text</@base64-encode>` in a Repeater or
//! Intruder request is replaced by the converted text when the request is
//! sent (docs/CONVERSION-TAGS.md has the syntax). A tag is one Decoder
//! operation under the Decoder's own name, so the two never drift apart.
//!
//! The upper half is pure: parse, then expand innermost first, with bounded
//! depth and output. The lower half is the one hook the Repeater and Intruder
//! sends call. It does nothing unless that tool's switch is on, and only
//! these two tools call it: a proxied or scanned message is never read for
//! tags.

use std::borrow::Cow;
use std::ops::Range;

use webprobe_codec::decoder_ops::{self, Op};
use webprobe_intruder::intruder::Template;
use webprobe_support::util;

use crate::net::Shared;

/// The deepest nesting of tags.
pub const MAX_DEPTH: usize = 16;
/// The most bytes all the tags of one request may produce together, inner
/// results included: a few nested encodings grow without this.
pub const MAX_CONVERTED: usize = 16 * 1024 * 1024;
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

enum Piece {
    Text(Range<usize>),
    Open {
        op: Op,
        name: Range<usize>,
        offset: usize,
    },
    Close,
}

/// A message whose tags are well formed.
pub struct Tagged<'a> {
    input: &'a [u8],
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

/// Read the tags of `input`. `<@` or `</@` followed by a letter is a tag;
/// followed by another `@` it is that text itself, one `@` shorter; followed
/// by anything else it is ordinary text.
pub fn parse(input: &[u8]) -> Result<Tagged<'_>, TagError> {
    let mut pieces = Vec::new();
    let mut open: Vec<(Op, Range<usize>, usize)> = Vec::new();
    let mut changes = false;
    // The start of the text not yet taken, and where to look next.
    let (mut start, mut i) = (0, 0);
    while i < input.len() {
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
        let end = after
            + input[after..]
                .iter()
                .take_while(|b| is_name_byte(**b))
                .count();
        let at = || At::of(input, i);
        let name = || text_of(input, after..end);
        let next = input.get(end).copied();
        pieces.push(Piece::Text(start..i));
        if closing {
            if next != Some(b'>') {
                return Err(TagError::Unfinished { at: at() });
            }
            let Some((op, open_name, open_offset)) = open.pop() else {
                return Err(TagError::Unopened {
                    name: name(),
                    at: at(),
                });
            };
            if decoder_ops::parse_op(&name()) != Some(op) {
                return Err(TagError::Mismatched {
                    name: name(),
                    at: at(),
                    open: text_of(input, open_name),
                    open_at: At::of(input, open_offset),
                });
            }
            pieces.push(Piece::Close);
        } else {
            let Some(op) = decoder_ops::parse_op(&name()) else {
                return Err(TagError::Unknown {
                    name: name(),
                    at: at(),
                });
            };
            match next {
                Some(b'>') => {}
                Some(b'(') => {
                    return Err(TagError::Argument {
                        name: name(),
                        at: at(),
                    });
                }
                _ => return Err(TagError::Unfinished { at: at() }),
            }
            if open.len() == MAX_DEPTH {
                return Err(TagError::TooDeep { at: at() });
            }
            open.push((op, after..end, i));
            pieces.push(Piece::Open {
                op,
                name: after..end,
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
    Ok(Tagged {
        input,
        pieces,
        changes,
    })
}

impl<'a> Tagged<'a> {
    /// The message with every tag converted, innermost first. Borrowed when
    /// it holds no tag and no escape.
    pub fn expand(&self) -> Result<Cow<'a, [u8]>, TagError> {
        let input = self.input;
        if !self.changes {
            return Ok(Cow::Borrowed(input));
        }
        let mut current = Vec::new();
        let mut outer = Vec::new();
        let mut converted = 0usize;
        for piece in &self.pieces {
            match piece {
                Piece::Text(range) => current.extend_from_slice(&input[range.clone()]),
                Piece::Open { op, name, offset } => {
                    outer.push((std::mem::take(&mut current), *op, name.clone(), *offset));
                }
                Piece::Close => {
                    // `parse` pairs every Close with an Open.
                    let Some((mut parent, op, name, offset)) = outer.pop() else {
                        continue;
                    };
                    let out = decoder_ops::apply_bytes(op, &current).map_err(|e| {
                        TagError::Failed {
                            name: text_of(input, name),
                            at: At::of(input, offset),
                            reason: e.0,
                        }
                    })?;
                    converted = converted.saturating_add(out.len());
                    if converted > MAX_CONVERTED {
                        return Err(TagError::TooLarge {
                            at: At::of(input, offset),
                        });
                    }
                    parent.extend_from_slice(&out);
                    current = parent;
                }
            }
        }
        Ok(Cow::Owned(current))
    }
}

/// [`parse`] and [`Tagged::expand`] in one.
pub fn expand(input: &[u8]) -> Result<Cow<'_, [u8]>, TagError> {
    parse(input)?.expand()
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
pub fn name_of(op: Op) -> String {
    match op {
        Op::Hash(spec) => format!("hash:{}", spec.label),
        _ => decoder_ops::OP_NAMES
            .iter()
            .find(|(_, o)| *o == op)
            .map(|(name, _)| (*name).to_string())
            .unwrap_or_default(),
    }
}

/// `text` inside the tag of `op`.
pub fn wrap(op: Op, text: &str) -> String {
    let name = name_of(op);
    format!("<@{name}>{text}</@{name}>")
}

// ---------- The send hook ----------

/// The tools whose sends expand tags, each with a switch of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagTool {
    Repeater,
    Intruder,
}

/// The tool's "Expand conversion tags" project setting.
pub fn switched_on(shared: &Shared, tool: TagTool) -> bool {
    let settings = crate::tool_settings::get(shared);
    match tool {
        TagTool::Repeater => settings.repeater_expand_tags,
        TagTool::Intruder => settings.intruder_expand_tags,
    }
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
    Ok(match expand(request)? {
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
        parse(plain.as_bytes())?;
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
