//! Laying a GraphQL document out again. Only whitespace and commas (which
//! GraphQL ignores) change: every other token is written as it was.

/// One token. Commas are not tokens here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Punct,
    Name,
    /// A number or a string, block strings included.
    Value,
    Comment,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Token<'a> {
    kind: Kind,
    text: &'a str,
}

/// None for text that is not a row of GraphQL tokens (an open string, a
/// stray character): it is then shown as it is.
fn tokens(doc: &str) -> Option<Vec<Token<'_>>> {
    let b = doc.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let start = i;
        let kind = match b[i] {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => {
                i += 1;
                continue;
            }
            // A byte order mark is ignored too.
            0xef if b[i..].starts_with(b"\xef\xbb\xbf") => {
                i += 3;
                continue;
            }
            b'#' => {
                while i < b.len() && b[i] != b'\n' && b[i] != b'\r' {
                    i += 1;
                }
                Kind::Comment
            }
            b'{' | b'}' | b'(' | b')' | b'[' | b']' | b':' | b'!' | b'$' | b'@' | b'=' | b'|'
            | b'&' => {
                i += 1;
                Kind::Punct
            }
            b'.' if b[i..].starts_with(b"...") => {
                i += 3;
                Kind::Punct
            }
            b'"' if b[i..].starts_with(b"\"\"\"") => {
                i += 3;
                loop {
                    if i >= b.len() {
                        return None;
                    }
                    if b[i..].starts_with(b"\\\"\"\"") {
                        i += 4;
                    } else if b[i..].starts_with(b"\"\"\"") {
                        i += 3;
                        break;
                    } else {
                        i += 1;
                    }
                }
                Kind::Value
            }
            b'"' => {
                i += 1;
                loop {
                    match b.get(i)? {
                        b'"' => break,
                        b'\\' => i += 2,
                        b'\n' | b'\r' => return None,
                        _ => i += 1,
                    }
                }
                i += 1;
                Kind::Value
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                Kind::Name
            }
            c if c.is_ascii_digit() || c == b'-' => {
                i += 1;
                while i < b.len()
                    && (b[i].is_ascii_alphanumeric()
                        || b[i] == b'.'
                        || (matches!(b[i], b'+' | b'-') && matches!(b[i - 1], b'e' | b'E')))
                {
                    i += 1;
                }
                Kind::Value
            }
            _ => return None,
        };
        out.push(Token {
            kind,
            text: doc.get(start..i)?,
        });
    }
    Some(out)
}

/// Whether a value or a type can end with this token.
fn ends_value(t: Token<'_>) -> bool {
    matches!(t.kind, Kind::Name | Kind::Value) || matches!(t.text, ")" | "]" | "}" | "!")
}

/// `doc` with one selection per line and two-space indents, or `doc` itself
/// when it cannot be read.
pub fn format_query(doc: &str) -> String {
    let Some(tokens) = tokens(doc) else {
        return doc.to_string();
    };
    let mut out = String::with_capacity(doc.len() * 2);
    // Selection sets open around us.
    let mut indent = 0usize;
    // Parentheses, brackets and object values: inside them all is one line.
    let mut inline = 0usize;
    let newline = |out: &mut String, depth: usize| {
        out.push('\n');
        for _ in 0..depth {
            out.push_str("  ");
        }
    };
    for (i, &t) in tokens.iter().enumerate() {
        let prev = i.checked_sub(1).map(|p| tokens[p]);
        let closes_block = inline == 0 && t.text == "}";
        if closes_block {
            indent = indent.saturating_sub(1);
        }
        if let Some(p) = prev {
            if p.kind == Kind::Comment || t.kind == Kind::Comment {
                newline(&mut out, indent);
            } else if inline > 0 {
                let tight = matches!(p.text, "(" | "[" | "{" | "$" | "@" | "...")
                    || matches!(t.text, ")" | "]" | "}" | ":" | "!" | "(");
                if !tight {
                    let separate =
                        ends_value(p) && !matches!(t.text, "@" | "=" | "|" | "&");
                    out.push_str(if separate { ", " } else { " " });
                }
            } else if t.text == "{" {
                out.push(' ');
            } else if closes_block || p.text == "{" {
                newline(&mut out, indent);
            } else if p.text == "}" {
                if indent == 0 {
                    out.push('\n');
                }
                newline(&mut out, indent);
            } else {
                // `... on T` keeps `on` and the type beside the dots.
                let type_condition =
                    p.kind == Kind::Name && p.text == "on" && i >= 2 && tokens[i - 2].text == "...";
                let next_selection = indent > 0
                    && (t.kind == Kind::Name || t.text == "...")
                    && (matches!(p.kind, Kind::Name | Kind::Value) || p.text == ")")
                    && !type_condition;
                if next_selection {
                    newline(&mut out, indent);
                } else if !matches!(p.text, "$" | "@")
                    && !(p.text == "..." && t.text != "on")
                    && !matches!(t.text, "(" | ":" | "!" | ")")
                {
                    out.push(' ');
                }
            }
        }
        out.push_str(t.text);
        match t.text {
            "{" if inline == 0 => indent += 1,
            "(" | "[" | "{" => inline += 1,
            ")" | "]" | "}" if !closes_block => inline = inline.saturating_sub(1),
            _ => {}
        }
    }
    out
}

/// Valid JSON text without the whitespace between its tokens; keys keep their
/// order and values their spelling.
pub fn compact_json(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_string = false;
    let mut escaped = false;
    for c in text.chars() {
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
        } else if !c.is_ascii_whitespace() {
            in_string = c == '"';
            out.push(c);
        }
    }
    out
}

/// The tokens of a document, for tests that a layout kept them all.
#[cfg(test)]
pub(super) fn token_texts(doc: &str) -> Option<Vec<String>> {
    tokens(doc).map(|t| t.iter().map(|t| t.text.to_string()).collect())
}
