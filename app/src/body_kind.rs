//! What a message body is written in, for the Pretty view and its colours.

/// The formats a message pane knows how to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyKind {
    /// JSON, JSON lines included.
    Json,
    Xml,
    Html,
    JavaScript,
    Css,
    /// `application/x-www-form-urlencoded`.
    Form,
    Multipart,
    /// Server-sent events.
    EventStream,
    GraphQl,
    /// Anything else.
    Text,
}

impl BodyKind {
    /// The format of `body`: what `content_type` says, unless the body plainly
    /// is something else (servers label JSON as HTML, and errors as JSON).
    /// Without a useful type, what the body looks like.
    pub fn of(content_type: Option<&str>, body: &str) -> Self {
        let start = body.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
        let media = content_type
            .and_then(|t| t.split(';').next())
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let looks = Self::looks_like(start);
        let has = |part: &str| media.contains(part);
        let named = if has("json") {
            Self::Json
        } else if media == "text/event-stream" {
            Self::EventStream
        } else if has("html") {
            Self::Html
        } else if has("xml") {
            Self::Xml
        } else if has("javascript") || has("ecmascript") {
            Self::JavaScript
        } else if media == "text/css" {
            Self::Css
        } else if media == "application/x-www-form-urlencoded" {
            Self::Form
        } else if media.starts_with("multipart/") {
            Self::Multipart
        } else if media == "application/graphql" {
            Self::GraphQl
        } else {
            return looks;
        };
        match (named, looks) {
            (Self::Html | Self::Xml | Self::Form | Self::EventStream, Self::Json) => looks,
            (Self::Json | Self::JavaScript | Self::Css, Self::Html | Self::Xml) => looks,
            _ => named,
        }
    }

    /// The value of the Content-Type header in a message's `head`.
    pub fn content_type(head: &str) -> Option<&str> {
        head.lines().skip(1).find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-type")
                .then(|| value.trim())
        })
    }

    fn looks_like(start: &str) -> Self {
        let bytes = start.as_bytes();
        let next = bytes
            .iter()
            .skip(1)
            .copied()
            .find(|b| !b.is_ascii_whitespace());
        match bytes.first() {
            Some(b'{') if matches!(next, None | Some(b'"' | b'}')) => return Self::Json,
            Some(b'[')
                if matches!(
                    next,
                    None | Some(
                        b'"' | b']' | b'[' | b'{' | b'-' | b'0'..=b'9' | b't' | b'f' | b'n'
                    )
                ) =>
            {
                return Self::Json;
            }
            Some(b'<') => {
                let begins = |tag: &str| {
                    start
                        .get(..tag.len())
                        .is_some_and(|s| s.eq_ignore_ascii_case(tag))
                };
                if begins("<!doctype html") || begins("<html") {
                    return Self::Html;
                }
                if bytes
                    .get(1)
                    .is_some_and(|b| b.is_ascii_alphabetic() || matches!(b, b'?' | b'!' | b'_'))
                {
                    return Self::Xml;
                }
            }
            _ => {}
        }
        let first = start.lines().next().unwrap_or_default();
        let rest = start.lines().nth(1).unwrap_or_default();
        let field = |line: &str| {
            ["data:", "event:", "id:", "retry:"]
                .iter()
                .any(|f| line.starts_with(f))
        };
        // One such line could be anything; a stream has a second or a blank.
        if field(first) && (field(rest) || rest.is_empty()) && start.contains("data:") {
            return Self::EventStream;
        }
        Self::Text
    }
}

#[cfg(test)]
mod tests {
    use super::BodyKind::{self, *};

    #[test]
    fn the_type_decides_unless_the_body_plainly_differs() {
        for (media, body, want) in [
            ("application/json; charset=utf-8", "{\"a\":1}", Json),
            ("application/problem+json", "{\"a\":1}", Json),
            ("application/json", "<html><body>502</body></html>", Html),
            ("text/html", "{\"a\":1}", Json),
            ("Text/HTML", "<p>hi", Html),
            ("application/xhtml+xml", "<html/>", Html),
            ("image/svg+xml", "<svg/>", Xml),
            ("application/soap+xml", "<a/>", Xml),
            ("text/javascript", "var a={}", JavaScript),
            ("application/javascript", "cb({\"a\":1})", JavaScript),
            ("text/css", "a{b:c}", Css),
            ("application/x-www-form-urlencoded", "a=1&b=2", Form),
            ("multipart/form-data; boundary=x", "--x\r\n", Multipart),
            ("text/event-stream", "data: 1\n\n", EventStream),
            ("application/graphql", "{ me { id } }", GraphQl),
            ("text/plain", "a=1&b=2", Text),
        ] {
            assert_eq!(BodyKind::of(Some(media), body), want, "{media} {body}");
        }
    }

    #[test]
    fn a_body_without_a_type_is_known_by_its_looks() {
        for (body, want) in [
            ("\u{feff} {\"a\":1}", Json),
            ("[1,2]", Json),
            ("[INFO] started", Text),
            ("{not json}", Text),
            ("<!DOCTYPE html><p>", Html),
            ("<?xml version=\"1.0\"?><a/>", Xml),
            ("< 5 items", Text),
            ("event: ping\ndata: {}\n\n", EventStream),
            ("data: {}\n\n", EventStream),
            ("data: is a word\nand more text", Text),
            ("plain", Text),
            ("", Text),
        ] {
            assert_eq!(BodyKind::of(None, body), want, "{body}");
        }
    }

    #[test]
    fn the_content_type_is_read_from_the_head() {
        let head = "HTTP/1.1 200 OK\r\nServer: x\r\ncontent-type: text/html; charset=a\r\nA: b";
        assert_eq!(BodyKind::content_type(head), Some("text/html; charset=a"));
        assert_eq!(BodyKind::content_type("GET / HTTP/1.1\r\nHost: a"), None);
    }
}
