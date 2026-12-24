//! Message bodies laid out for the Pretty view.
//!
//! A layout only adds and removes white space between the parts of a body.
//! Strings, comments and preformatted text are copied as they are, and
//! [`body`] checks that no other character was lost or moved.

mod code;
mod json;
mod markup;

use crate::body_kind::BodyKind;

/// Bodies longer than this are not laid out. A message pane shows a preview of
/// at most `msgpane::PREVIEW_MAX_BYTES`, up to three times that once decoded
/// from a one-byte character set.
const MAX_IN: usize = 4 << 20;
/// Nor are the few whose layout would be far longer than they are: deep
/// nesting with little in it is nearly all indentation.
const MAX_OUT: usize = 32 << 20;
/// Markup and code stop moving right here; real pages nest deeper.
const MAX_INDENT: usize = 40;
/// Multipart bodies hold multipart bodies; this many levels are followed.
const MAX_NESTED: usize = 3;

/// The value of the Content-Type header in a message's `head`.
pub fn content_type(head: &str) -> Option<&str> {
    head.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-type")
            .then(|| value.trim())
    })
}

/// `text`, the body of a message of type `content_type`, laid out; `None` when
/// it is best shown as it is. A body that stops part way, as the preview of a
/// large message does, is laid out as far as it goes.
pub fn body(content_type: Option<&str>, text: &str) -> Option<String> {
    if text.len() > MAX_IN {
        return None;
    }
    let out = layout(content_type, text, 0)?;
    (out.len() <= MAX_OUT && same_but_for_spacing(text, &out)).then_some(out)
}

fn same_but_for_spacing(a: &str, b: &str) -> bool {
    a.chars()
        .filter(|c| !c.is_whitespace())
        .eq(b.chars().filter(|c| !c.is_whitespace()))
}

fn layout(content_type: Option<&str>, text: &str, nested: usize) -> Option<String> {
    match BodyKind::of(content_type, text) {
        BodyKind::Json => json::layout(text).or_else(|| jsonp(text)),
        BodyKind::Xml => {
            let named = content_type.is_some_and(|t| t.to_ascii_lowercase().contains("xml"));
            markup::xml(text, named)
        }
        BodyKind::Html => markup::html(text),
        BodyKind::JavaScript => json::layout(text)
            .or_else(|| jsonp(text))
            .or_else(|| code::script(text)),
        BodyKind::Css => code::style(text),
        BodyKind::Form => form(text),
        BodyKind::Multipart => multipart(text, nested),
        BodyKind::EventStream => events(text),
        BodyKind::GraphQl => Some(webprobe_core::graphql::format::format_query(text)),
        BodyKind::Text => json::layout(text).or_else(|| jsonp(text)),
    }
}

/// JSON handed to a function: `callback({"a":1});`.
fn jsonp(text: &str) -> Option<String> {
    let start = text.trim_start();
    let call = start.strip_prefix("/**/").unwrap_or(start).trim_start();
    let open = call.as_bytes().iter().take(256).position(|b| *b == b'(')?;
    let name = call[..open].trim_end();
    let first = name.chars().next()?;
    let in_name = |c: char| c.is_alphanumeric() || "_$.[]\"'".contains(c);
    if !(first.is_alphabetic() || matches!(first, '_' | '$')) || !name.chars().all(in_name) {
        return None;
    }
    let before = &start[..start.len() - call.len() + open + 1];
    let args = &call[open + 1..];
    let inner = args.trim_end();
    let inner = inner.strip_suffix(';').unwrap_or(inner).trim_end();
    let laid = match inner.strip_suffix(')') {
        Some(value) => json::layout_whole(value).map(|json| {
            let after = args[value.len()..].trim_end();
            format!("{json}{after}")
        }),
        None => None,
    };
    // No closing bracket: the message was cut inside the value.
    let laid = laid.or_else(|| json::layout(args))?;
    Some(format!("{before}{laid}"))
}

/// One parameter per line. The `&` stays at the end of the line it ends.
fn form(text: &str) -> Option<String> {
    let text = text.trim();
    if !text.contains('&') || text.contains(char::is_whitespace) {
        return None;
    }
    Some(text.replace('&', "&\n"))
}

/// Server-sent events, with the JSON of each `data:` line laid out.
fn events(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len() * 2);
    let mut lines = text.trim_end().split('\n').peekable();
    while let Some(line) = lines.next() {
        let line = line.trim_end_matches('\r');
        let value = line.strip_prefix("data:").map(str::trim_start);
        let json = value.and_then(|v| match lines.peek() {
            Some(_) => json::layout_whole(v),
            None => json::layout(v),
        });
        match json {
            Some(json) => {
                out.push_str("data: ");
                out.push_str(&json);
            }
            None => out.push_str(line),
        }
        if lines.peek().is_some() {
            out.push('\n');
        }
    }
    Some(out)
}

/// A multipart body with each part laid out by its own type.
fn multipart(text: &str, nested: usize) -> Option<String> {
    let delimiter = text.trim_start().lines().next()?.trim_end();
    if nested >= MAX_NESTED || delimiter.len() < 3 || !delimiter.starts_with("--") {
        return None;
    }
    let mut out = String::with_capacity(text.len() * 2);
    for (i, part) in text.split(delimiter).enumerate() {
        if i > 0 {
            out.push_str(delimiter);
        }
        let blank = part
            .find("\r\n\r\n")
            .map(|at| at + 4)
            .or_else(|| part.find("\n\n").map(|at| at + 2));
        let laid = blank.and_then(|at| {
            let (head, content) = part.split_at(at);
            let end = content.trim_end_matches(['\r', '\n']).len();
            let (content, after) = content.split_at(end);
            let laid = layout(content_type(head), content, nested + 1)?;
            Some(format!("{head}{laid}{after}"))
        });
        out.push_str(laid.as_deref().unwrap_or(part));
    }
    Some(out)
}

/// Start a line in `out`, `depth` levels in.
fn new_line(out: &mut String, depth: usize) {
    out.push('\n');
    for _ in 0..depth.min(MAX_INDENT) {
        out.push_str("  ");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn laid(media: &str, text: &str) -> Option<String> {
        body(Some(media), text)
    }

    #[test]
    fn events_keep_their_lines_and_show_their_json() {
        let text = ": hi\r\nid: 7\r\nevent: add\r\ndata: {\"a\":[1]}\r\n\r\ndata: [DONE]\r\n\r\n";
        assert_eq!(
            laid("text/event-stream", text).as_deref(),
            Some(": hi\nid: 7\nevent: add\ndata: {\n  \"a\": [\n    1\n  ]\n}\n\ndata: [DONE]")
        );
        // The last event cut; a value on several lines is left alone.
        assert_eq!(
            laid(
                "text/event-stream",
                "data: {\ndata: }\n\ndata: {\"a\":1,\"b"
            )
            .as_deref(),
            Some("data: {\ndata: }\n\ndata: {\n  \"a\": 1,\n  \"b")
        );
    }

    #[test]
    fn jsonp_keeps_its_call() {
        for (text, want) in [
            ("cb({\"a\":1});", "cb({\n  \"a\": 1\n});"),
            ("/**/ a.b_$1([2])", "/**/ a.b_$1([\n  2\n])"),
            ("cb({\"a\":\")\",\"b", "cb({\n  \"a\": \")\",\n  \"b"),
        ] {
            assert_eq!(laid("text/javascript", text).as_deref(), Some(want));
            assert_eq!(laid("text/plain", text).as_deref(), Some(want));
        }
        for text in [
            "cb(1)",
            "cb({a:1})",
            "cb({\"a\":1}, 2)",
            "say (\"hi\")",
            "(1)",
        ] {
            assert_eq!(laid("text/plain", text), None, "{text}");
        }
    }

    #[test]
    fn a_form_has_one_parameter_per_line() {
        let media = "application/x-www-form-urlencoded";
        assert_eq!(
            laid(media, "a=1&b=%26&c").as_deref(),
            Some("a=1&\nb=%26&\nc")
        );
        assert_eq!(laid(media, "a=1"), None);
        assert_eq!(laid(media, "Tom & Jerry"), None);
    }

    #[test]
    fn each_part_of_a_multipart_body_is_laid_out_by_its_type() {
        let text = "--x\r\nContent-Disposition: form-data; name=\"j\"\r\nContent-Type: application/json\r\n\r\n{\"a\":1}\r\n--x\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nplain  text\r\n--x--\r\n";
        let want = text.replace("{\"a\":1}", "{\n  \"a\": 1\n}");
        assert_eq!(laid("multipart/form-data; boundary=x", text), Some(want));
    }

    #[test]
    fn a_body_nested_thousands_deep_takes_little_room() {
        let json = format!("{}1{}", "[".repeat(100_000), "]".repeat(100_000));
        let xml = format!("{}{}", "<a>".repeat(100_000), "</a>".repeat(100_000));
        for text in [json, xml] {
            assert!(body(None, &text).is_none_or(|laid| laid.len() <= MAX_OUT));
        }
        // Nesting as real bodies have it is laid out.
        let json = format!("{}1{}", "[".repeat(100), "]".repeat(100));
        assert_eq!(body(None, &json).unwrap().lines().count(), 201);
    }

    #[test]
    fn a_layout_that_loses_text_is_not_used() {
        assert!(same_but_for_spacing("a b\nc", "ab c"));
        assert!(!same_but_for_spacing("ab", "ba"));
        assert!(!same_but_for_spacing("ab", "abc"));
    }

    /// Cut anywhere, every format is laid out or left alone, and keeps its text.
    #[test]
    fn a_body_cut_anywhere_keeps_its_text() {
        for (media, text) in [
            ("text/html", markup::tests::PAGE),
            ("application/xml", markup::tests::DOCUMENT),
            ("text/javascript", code::tests::SCRIPT),
            ("text/css", code::tests::STYLE),
            (
                "text/event-stream",
                "event: é\ndata: {\"a\":\"é\"}\n\ndata: x\n\n",
            ),
            ("text/javascript", "cb({\"a\":\"é\",\"b\":[1.5,null]});"),
            (
                "multipart/mixed",
                "--é\r\nA: b\r\n\r\n{\"a\":1}\r\n--é--\r\n",
            ),
        ] {
            for at in (0..=text.len()).filter(|at| text.is_char_boundary(*at)) {
                let part = &text[..at];
                if let Some(out) = layout(Some(media), part, 0) {
                    assert!(
                        same_but_for_spacing(part, &out),
                        "{media}: {part}\n--\n{out}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_content_type_is_read_from_the_head() {
        let head = "HTTP/1.1 200 OK\r\nServer: x\r\ncontent-type: text/html; charset=a\r\nA: b";
        assert_eq!(content_type(head), Some("text/html; charset=a"));
        assert_eq!(content_type("GET / HTTP/1.1\r\nHost: a"), None);
    }
}
