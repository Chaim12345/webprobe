//! JSON laid out for the Pretty view.

use serde::de::IgnoredAny;

/// Bodies longer than this are not laid out. A message pane shows a preview of
/// at most `msgpane::PREVIEW_MAX_BYTES`, up to three times that once decoded
/// from a one-byte character set.
const MAX_IN: usize = 4 << 20;
/// Nor are the few whose layout would be far longer than they are: deep
/// nesting with little in it is nearly all indentation.
const MAX_OUT: usize = 32 << 20;

/// What servers put before JSON so that a page cannot load it as a script.
const GUARDS: [&str; 7] = [
    ")]}',",
    ")]}'",
    "while(1);",
    "while (1);",
    "for(;;);",
    "for (;;);",
    "{}&&",
];

/// `body` laid out one member per line with two-space indents, or `None` when
/// it is not JSON.
///
/// JSON that stops part way is laid out as far as it goes: a pane shows only
/// the start of a large message, and a server can drop the connection. So are
/// several objects or arrays one after another (JSON lines). A byte order mark
/// and a guard such as `)]}'` stay in front, where the server put them.
pub fn layout(body: &str) -> Option<String> {
    let text = body.trim_start();
    if text.len() > MAX_IN {
        return None;
    }
    let after_mark = text.trim_start_matches('\u{feff}').trim_start();
    let json = GUARDS
        .iter()
        .find_map(|g| after_mark.strip_prefix(g))
        .unwrap_or(after_mark)
        .trim_start();
    if !is_json_so_far(json) {
        return None;
    }
    let before = &text[..text.len() - json.len()];
    let mut out = String::with_capacity(json.len() * 2);
    out.push_str(before.trim_end());
    if !before.trim_end().trim_start_matches('\u{feff}').is_empty() {
        out.push('\n');
    }
    indent(json, &mut out)?;
    Some(out)
}

/// Whether `text` is one or more objects and arrays, the last of which may
/// stop part way.
fn is_json_so_far(text: &str) -> bool {
    let whole = text;
    let text = before_cut_number(whole);
    // A number cut short is inside a value, not after the last one.
    let may_end = text.len() == whole.len();
    let container = |at: usize| {
        text.get(at..)
            .is_some_and(|rest| rest.trim_start().starts_with(['{', '[']))
    };
    if !container(0) {
        return false;
    }
    let mut values = serde_json::Deserializer::from_str(text).into_iter::<IgnoredAny>();
    while let Some(value) = values.next() {
        match value {
            Ok(_) => {
                let at = values.byte_offset();
                if !container(at) {
                    return may_end && text[at..].trim_start().is_empty();
                }
            }
            Err(e) => return e.is_eof(),
        }
    }
    may_end
}

/// `text` without a last number that stops where one cannot end, as `-`, `1.`
/// and `2e-` do. The parser calls those wrong rather than unfinished.
fn before_cut_number(text: &str) -> &str {
    if !text.ends_with(['-', '+', '.', 'e', 'E']) {
        return text;
    }
    let at = text
        .rfind(|c: char| !matches!(c, '0'..='9' | '-' | '+' | '.' | 'e' | 'E'))
        .map_or(0, |i| {
            i + text[i..].chars().next().map_or(0, char::len_utf8)
        });
    let goes_on = serde_json::from_str::<IgnoredAny>(&format!("{}0", &text[at..])).is_ok();
    if goes_on { &text[..at] } else { text }
}

/// Lay out `text`, which `is_json_so_far`, after what `out` holds. The text is
/// re-spaced, not re-serialised: keys keep the order the server sent them in,
/// duplicate keys stay, and numbers and escapes read exactly as on the wire.
/// `None` when the result would be longer than [`MAX_OUT`].
fn indent(text: &str, out: &mut String) -> Option<()> {
    fn line(out: &mut String, depth: usize) {
        out.push('\n');
        for _ in 0..depth {
            out.push_str("  ");
        }
    }
    let mut depth = 0usize;
    let mut first = true;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if out.len() > MAX_OUT {
            return None;
        }
        match c {
            '"' => {
                out.push(c);
                let mut escaped = false;
                for s in chars.by_ref() {
                    out.push(s);
                    if escaped {
                        escaped = false;
                    } else if s == '\\' {
                        escaped = true;
                    } else if s == '"' {
                        break;
                    }
                }
            }
            '{' | '[' => {
                // The next of several values starts its own line.
                if depth == 0 && !std::mem::take(&mut first) {
                    line(out, 0);
                }
                out.push(c);
                while chars.peek().is_some_and(|n| n.is_whitespace()) {
                    chars.next();
                }
                match chars.peek() {
                    // An empty object or array stays on one line.
                    Some('}' | ']') => out.extend(chars.next()),
                    // Cut right here.
                    None => {}
                    Some(_) => {
                        depth += 1;
                        line(out, depth);
                    }
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                line(out, depth);
                out.push(c);
            }
            ',' => {
                out.push(c);
                while chars.peek().is_some_and(|n| n.is_whitespace()) {
                    chars.next();
                }
                if chars.peek().is_some() {
                    line(out, depth);
                }
            }
            ':' => out.push_str(": "),
            c if c.is_whitespace() => {}
            c => out.push(c),
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The layout with the spacing outside strings taken out again.
    fn squeezed(text: &str) -> String {
        let (mut out, mut inside, mut escaped) = (String::new(), false, false);
        for c in text.chars() {
            if inside || !c.is_whitespace() {
                out.push(c);
            }
            if escaped {
                escaped = false;
            } else if inside && c == '\\' {
                escaped = true;
            } else if c == '"' {
                inside = !inside;
            }
        }
        out
    }

    #[test]
    fn json_cut_anywhere_is_laid_out_as_far_as_it_goes() {
        let whole = r#"{"id":10,"tags":["a\"b\u00e9","x, y"],"none":[],"on":true,"in":{"n":-1.5e-3,"z":null}}"#;
        for cut in 1..whole.len() {
            let part = &whole[..cut];
            let shown = layout(part).unwrap_or_else(|| panic!("not laid out: {part}"));
            assert_eq!(squeezed(&shown), part, "{shown}");
        }
        assert_eq!(
            layout(r#"[{"id":0,"role":"member"},{"id":1,"ro"#).as_deref(),
            Some(
                "[\n  {\n    \"id\": 0,\n    \"role\": \"member\"\n  },\n  {\n    \"id\": 1,\n    \"ro"
            )
        );
    }

    #[test]
    fn json_lines_and_values_in_a_row_are_each_laid_out() {
        let want = "{\n  \"a\": 1\n}\n{}\n[\n  2\n]";
        assert_eq!(layout("{\"a\":1}\n{}\r\n[2]\n").as_deref(), Some(want));
        assert_eq!(layout("{\"a\":1}{}[2]").as_deref(), Some(want));
        // The last one cut.
        assert_eq!(
            layout("{\"a\":1}\n{\"a\":").as_deref(),
            Some("{\n  \"a\": 1\n}\n{\n  \"a\": ")
        );
    }

    #[test]
    fn a_guard_or_a_byte_order_mark_stays_in_front() {
        for guard in GUARDS {
            let want = format!("{guard}\n{{\n  \"a\": 1\n}}");
            assert_eq!(layout(&format!("{guard}{{\"a\":1}}")).as_ref(), Some(&want));
            assert_eq!(
                layout(&format!("{guard}\n{{\"a\":1}}")).as_ref(),
                Some(&want)
            );
        }
        assert_eq!(
            layout("\u{feff}{\"a\":1}").as_deref(),
            Some("\u{feff}{\n  \"a\": 1\n}")
        );
    }

    #[test]
    fn other_text_is_not_json() {
        for text in [
            "",
            "plain text",
            "12",
            "\"text\"",
            "{not json}",
            "{'a': 1}",
            "{\"a\": 1,}",
            "[INFO] started",
            "[1] first note",
            "[1] 2",
            "[1]...",
            "[1..",
            "[1]-",
            "{\"a\":1} trailing words",
            "{\"a\":1},{\"a\":2}",
            "body { margin: 0 }",
            "while(1); do_something()",
            ")]}'",
            "callback({\"a\":1})",
            "<a>{\"a\":1}</a>",
        ] {
            assert_eq!(layout(text), None, "{text}");
        }
    }

    /// Mostly indentation: refused before it fills the memory.
    #[test]
    fn a_layout_far_longer_than_the_body_is_refused() {
        let deep = format!("{}{}", "[".repeat(120), "1,".repeat(500_000));
        assert_eq!(layout(&deep), None);
        assert_eq!(layout(&format!("[{}", "1,".repeat(MAX_IN / 2))), None);
    }
}
