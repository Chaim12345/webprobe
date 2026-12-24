//! Packed JavaScript and CSS laid out one statement or rule per line.
//!
//! Code that has lines of its own is left as its author wrote it. A line is
//! only broken after `{`, `;`, `,` and `}`, or before `}`, where a line break
//! never ends a statement.

use super::{MAX_INDENT, new_line};

/// A line longer than this was not written by hand.
const PACKED: usize = 160;

fn is_packed(text: &str) -> bool {
    text.lines().any(|line| line.trim().len() > PACKED)
}

/// What an open bracket began.
#[derive(Clone, Copy, PartialEq)]
enum Open {
    Block,
    Object,
    /// `(` or `[`: nothing in it starts a line by itself.
    Group,
}

/// The code laid out so far.
struct Printer {
    out: String,
    open: Vec<Open>,
    /// A line break is due before the next piece.
    due: bool,
}

impl Printer {
    fn new(text: &str) -> Self {
        Self {
            out: String::with_capacity(text.len() * 2),
            open: Vec::new(),
            due: false,
        }
    }

    /// Levels in: brackets that hold lines.
    fn depth(&self) -> usize {
        // Only as many as are shown count; deep nesting must stay cheap.
        self.open
            .iter()
            .filter(|o| **o != Open::Group)
            .take(MAX_INDENT)
            .count()
    }

    fn push(&mut self, piece: &str) {
        if std::mem::take(&mut self.due) && !self.out.is_empty() {
            let kept = self.out.trim_end().len();
            self.out.truncate(kept);
            let depth = self.depth();
            new_line(&mut self.out, depth);
        }
        self.out.push_str(piece);
    }

    fn space(&mut self) {
        if !self.due && !self.out.is_empty() && !self.out.ends_with(char::is_whitespace) {
            self.out.push(' ');
        }
    }

    /// Close the innermost bracket with `}`, on its own line unless empty.
    fn close_block(&mut self) -> Option<Open> {
        let closed = self.open.pop();
        if self.out.trim_end().ends_with('{') {
            self.due = false;
            let kept = self.out.trim_end().len();
            self.out.truncate(kept);
        } else {
            self.due = true;
        }
        self.push("}");
        closed
    }
}

/// The end of a quoted string starting at `at`; a line break ends a broken one.
fn string_end(text: &[u8], at: usize) -> usize {
    let quote = text[at];
    let mut i = at + 1;
    while i < text.len() {
        match text[i] {
            b'\\' => i += 1,
            b'\n' => return i,
            b if b == quote => return i + 1,
            _ => {}
        }
        i += 1;
    }
    text.len()
}

/// The end of a template string starting at `at`, with what its `${}` hold.
fn template_end(text: &[u8], at: usize) -> usize {
    // One entry per template string; the braces open in its current `${`.
    let mut inside: Vec<Option<usize>> = vec![None];
    let mut i = at + 1;
    while i < text.len() {
        match (inside.last().copied().flatten(), text[i]) {
            (_, b'\\') => i += 1,
            (None, b'`') => {
                inside.pop();
                if inside.is_empty() {
                    return i + 1;
                }
            }
            (None, b'$') if text.get(i + 1) == Some(&b'{') => {
                i += 1;
                if let Some(top) = inside.last_mut() {
                    *top = Some(0);
                }
            }
            (None, _) => {}
            (Some(_), b'`') => inside.push(None),
            (Some(_), b'"' | b'\'') => {
                i = string_end(text, i);
                continue;
            }
            (Some(n), b'{') => *inside.last_mut().expect("not empty") = Some(n + 1),
            (Some(n), b'}') => *inside.last_mut().expect("not empty") = n.checked_sub(1),
            _ => {}
        }
        i += 1;
    }
    text.len()
}

/// How much text is read in all for slashes that turn out to begin no regular
/// expression. Without a limit, a text full of lone slashes would be read to
/// its end from each of them.
const REGEX_MISSES: usize = 8 << 20;

/// The end of a regular expression starting at `at`, flags included; `None`
/// when no such literal starts there, or it is longer than `most`.
fn regex_end(text: &[u8], at: usize, most: usize) -> Option<usize> {
    let mut class = false;
    let mut i = at + 1;
    while i < text.len().min(at + most) {
        match text[i] {
            b'\\' => i += 1,
            b'\n' => return None,
            b'[' => class = true,
            b']' => class = false,
            b'/' if !class => {
                let flags = text[i + 1..]
                    .iter()
                    .take_while(|b| b.is_ascii_alphabetic())
                    .count();
                return Some(i + 1 + flags);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The end of a comment starting at `at`, if one does.
fn comment_end(text: &[u8], at: usize, line_comments: bool) -> Option<usize> {
    let rest = &text[at..];
    if rest.starts_with(b"/*") {
        let end = rest[2..].windows(2).position(|w| w == b"*/");
        return Some(end.map_or(text.len(), |i| at + i + 4));
    }
    if line_comments && rest.starts_with(b"//") {
        let end = rest.iter().position(|b| *b == b'\n');
        return Some(end.map_or(text.len(), |i| at + i));
    }
    None
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') || b >= 0x80
}

/// The next byte at or after `at` that is not white space.
fn next_solid(text: &[u8], at: usize) -> Option<u8> {
    text.get(at..)?
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
}

/// Words after which a `/` starts a regular expression and a `{` an object.
const BEFORE_VALUE: &[&str] = &[
    "return",
    "typeof",
    "case",
    "in",
    "of",
    "delete",
    "void",
    "throw",
    "new",
    "instanceof",
    "yield",
    "await",
    "default",
];

/// JavaScript, when it is packed.
pub(super) fn script(text: &str) -> Option<String> {
    if !is_packed(text) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut p = Printer::new(text);
    // The last piece that is not white space or a comment.
    let mut last = "";
    let mut misses = REGEX_MISSES;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let ends_value = last
            .bytes()
            .last()
            .is_some_and(|b| is_word(b) || matches!(b, b')' | b']' | b'}' | b'"' | b'\'' | b'`'));
        let value_next = !ends_value || BEFORE_VALUE.contains(&last);
        let end = match b {
            _ if b.is_ascii_whitespace() => {
                if b == b'\n' {
                    p.due = true;
                } else {
                    p.space();
                }
                i += 1;
                continue;
            }
            b'/' => match comment_end(bytes, i, true) {
                Some(end) => {
                    p.push(&text[i..end]);
                    // Nothing may follow a line comment on its line.
                    p.due |= bytes[i + 1] == b'/';
                    i = end;
                    continue;
                }
                None if value_next => regex_end(bytes, i, misses).unwrap_or_else(|| {
                    let line = bytes[i..].iter().take(misses).take_while(|b| **b != b'\n');
                    misses -= line.count();
                    i + 1
                }),
                None => i + 1,
            },
            b'"' | b'\'' => string_end(bytes, i),
            b'`' => template_end(bytes, i),
            _ if is_word(b) => i + bytes[i..].iter().take_while(|b| is_word(**b)).count(),
            _ => i + 1,
        };
        let piece = &text[i..end];
        match piece {
            "{" => {
                let object = value_next && !last.ends_with('>') && !matches!(last, "" | ";" | "{")
                    || matches!(last, "let" | "const" | "var" | "import" | "export");
                if ends_value {
                    p.space();
                }
                p.push(piece);
                p.open.push(if object { Open::Object } else { Open::Block });
                p.due = true;
            }
            "}" => {
                let closed = p.close_block();
                let follows = next_solid(bytes, end);
                let word = follows.is_some_and(is_word);
                let comment = comment_end(bytes, end, true).is_some();
                // `else`, `catch` and the like go on; so does an expression.
                let goes_on = ["else", "catch", "finally", "while", "from"]
                    .iter()
                    .any(|w| word && text[end..].trim_start().starts_with(w));
                if goes_on {
                    p.space();
                } else if closed != Some(Open::Object) && (word || comment) {
                    p.due = true;
                }
            }
            "(" | "[" => {
                p.push(piece);
                p.open.push(Open::Group);
            }
            ")" | "]" => {
                if p.open.last() == Some(&Open::Group) {
                    p.open.pop();
                }
                p.push(piece);
            }
            ";" | "," => {
                p.push(piece);
                if p.open.last() == Some(&Open::Group) {
                    p.space();
                } else {
                    p.due = true;
                }
            }
            _ => p.push(piece),
        }
        last = piece;
        i = end;
    }
    p.out.truncate(p.out.trim_end().len());
    Some(p.out)
}

/// CSS, when it is packed.
pub(super) fn style(text: &str) -> Option<String> {
    if !is_packed(text) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut p = Printer::new(text);
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let end = match b {
            _ if b.is_ascii_whitespace() => {
                if b == b'\n' && p.open.last() != Some(&Open::Group) {
                    p.due = true;
                } else {
                    p.space();
                }
                i += 1;
                continue;
            }
            b'"' | b'\'' => string_end(bytes, i),
            b'\\' => i + 1,
            _ => comment_end(bytes, i, false).unwrap_or(i + 1),
        };
        // A character wider than a byte is copied whole.
        let end = (end..text.len())
            .find(|i| text.is_char_boundary(*i))
            .unwrap_or(text.len());
        let piece = &text[i..end];
        match piece {
            "{" => {
                p.space();
                p.push(piece);
                p.open.push(Open::Block);
                p.due = true;
            }
            "}" => {
                p.close_block();
                p.due = true;
            }
            "(" => {
                p.push(piece);
                p.open.push(Open::Group);
            }
            ")" => {
                if p.open.last() == Some(&Open::Group) {
                    p.open.pop();
                }
                p.push(piece);
            }
            ";" => {
                p.push(piece);
                p.due |= p.open.last() != Some(&Open::Group);
            }
            _ => p.push(piece),
        }
        i = end;
    }
    p.out.truncate(p.out.trim_end().len());
    Some(p.out)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(in crate::pretty) const SCRIPT: &str = "!function(e,t){var n={a:1,b:[2,3],\"é\":/[/\"]\\/{2}/g},r=e/2/t;if(e){for(var i=0;i<3;i++)t(i);}else{t({})}/* é;{ */return`x${{a:`}`}.a}y`}(window,function(){return\"a;b{}\"});export{a as b};let q=()=>{};// end;é\nq()";
    pub(in crate::pretty) const STYLE: &str = "@charset \"é;\";/*! a{b} */@media (max-width:600px){.a,.b>c{color:red;background:url(data:image/png;base64,AA==)}}.é:after{content:\"};\";margin:0 1px}.last{}.much-longer-than-one-line-of-code-is{padding:0}";

    #[test]
    fn a_packed_script_has_a_statement_per_line() {
        assert_eq!(
            script(SCRIPT).as_deref(),
            Some(
                "!function(e, t) {\n  var n={\n    a:1,\n    b:[2, 3],\n    \"é\":/[/\"]\\/{2}/g\n  },\n  r=e/2/t;\n  if(e) {\n    for(var i=0; i<3; i++)t(i);\n  } else {\n    t({})\n  }\n  /* é;{ */return`x${{a:`}`}.a}y`\n}(window, function() {\n  return\"a;b{}\"\n});\nexport {\n  a as b\n};\nlet q=()=>{};\n// end;é\nq()"
            )
        );
    }

    #[test]
    fn a_packed_style_has_a_declaration_per_line() {
        assert_eq!(
            style(STYLE).as_deref(),
            Some(
                "@charset \"é;\";\n/*! a{b} */@media (max-width:600px) {\n  .a,.b>c {\n    color:red;\n    background:url(data:image/png;base64,AA==)\n  }\n}\n.é:after {\n  content:\"};\";\n  margin:0 1px\n}\n.last {}\n.much-longer-than-one-line-of-code-is {\n  padding:0\n}"
            )
        );
    }

    #[test]
    fn code_with_lines_of_its_own_is_left_alone() {
        let written = "function a() {\n    return {b: 1, c: 2};\n}\n".repeat(50);
        assert_eq!(script(&written), None);
        assert_eq!(style("a { color: red }\nb { margin: 0 }\n"), None);
    }

    /// Broken code costs time in step with its size.
    #[test]
    fn broken_code_does_not_take_long() {
        let time = |bad: &str, size: usize| {
            let text = bad.repeat(size / bad.len());
            let started = std::time::Instant::now();
            let _ = script(&text);
            let _ = style(&text);
            started.elapsed()
        };
        for bad in [
            "{", "(", "}", "`${", "/", "/*", "=/[", "'", "a=/x", "é", "{a:",
        ] {
            // Eight times the text: about 8 times as long, or 64 times if each
            // piece reads the rest. A busy machine slows both.
            let (small, large) = (time(bad, 1 << 15), time(bad, 1 << 18));
            let most = small * 32 + std::time::Duration::from_secs(2);
            assert!(large < most, "{bad}: {small:?}, then {large:?}");
        }
    }
}
