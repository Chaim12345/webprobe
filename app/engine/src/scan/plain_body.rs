//! A request with a chunked body, as the checks read it.
//!
//! The checks take the body as it stands behind the head, and put another
//! there with its length. With chunks in it no JSON or form is found, and the
//! server reads the new body as chunks and refuses it (#2156). So a scan
//! works on the same request with its body in one piece.

use std::ops::Range;
use webprobe_codec::codec::{ChunkCursor, Chunked, scan_chunked};
use webprobe_support::util;

/// A request with its body in one piece.
pub struct Plain {
    pub request: Vec<u8>,
    /// What was taken over from the first one: where it stood there, and where
    /// it begins now.
    kept: Vec<(Range<usize>, usize)>,
}

/// How a request's body is framed.
pub enum Body {
    /// Not in chunks: the request is read as it is.
    AsItIs,
    /// In chunks that cannot be read, or that are compressed as well.
    Unreadable,
    Chunked(Plain),
}

/// The header lines of a head without its first line: name, and the whole line
/// with its end and the lines folded into it.
fn header_lines(head: &[u8]) -> Vec<(&[u8], Range<usize>)> {
    let mut out: Vec<(&[u8], Range<usize>)> = Vec::new();
    let mut at = 0;
    for line in head.split_inclusive(|b| *b == b'\n') {
        let range = at..at + line.len();
        at = range.end;
        if range.start == 0 {
            continue;
        }
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            if let Some((_, before)) = out.last_mut() {
                before.end = range.end;
            }
            continue;
        }
        if let Some(colon) = line.iter().position(|b| *b == b':') {
            out.push((line[..colon].trim_ascii(), range));
        }
    }
    out
}

impl Body {
    pub fn of(raw: &[u8]) -> Body {
        let Some(head_end) = util::find_head_end(raw) else {
            return Body::AsItIs;
        };
        let head = &raw[..head_end];
        let framing: Vec<_> = header_lines(head)
            .into_iter()
            .filter(|(name, _)| {
                name.eq_ignore_ascii_case(b"Transfer-Encoding")
                    || name.eq_ignore_ascii_case(b"Content-Length")
            })
            .collect();
        let mut codings = framing
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(b"Transfer-Encoding"))
            .map(|(name, line)| {
                let value = &head[line.clone()][name.len()..];
                let value = String::from_utf8_lossy(value).to_ascii_lowercase();
                value
                    .trim_matches(|c: char| c.is_whitespace() || c == ':')
                    .to_string()
            })
            .peekable();
        if codings.peek().is_none() {
            return Body::AsItIs;
        }
        // "gzip, chunked": without its chunks the body is still compressed,
        // and no header would say so.
        if !codings.all(|coding| coding == "chunked") {
            return Body::Unreadable;
        }

        let mut plain = Plain {
            request: Vec::with_capacity(raw.len()),
            kept: Vec::new(),
        };
        let mut data = Vec::new();
        let body = &raw[head_end..];
        let read = scan_chunked(body, &mut ChunkCursor::default(), |part| {
            // `part` is a piece of `body`.
            let from = head_end + (part.as_ptr() as usize - body.as_ptr() as usize);
            data.push(from..from + part.len());
        });
        if !matches!(read, Chunked::Complete(_)) {
            return Body::Unreadable;
        }
        let length: usize = data.iter().map(Range::len).sum();
        let mut at = 0;
        for (n, (_, line)) in framing.iter().enumerate() {
            plain.keep(raw, at..line.start);
            if n == 0 {
                let line = format!("Content-Length: {length}\r\n");
                plain.request.extend_from_slice(line.as_bytes());
            }
            at = line.end;
        }
        plain.keep(raw, at..head_end);
        for part in data {
            plain.keep(raw, part);
        }
        Body::Chunked(plain)
    }
}

impl Plain {
    fn keep(&mut self, raw: &[u8], part: Range<usize>) {
        self.kept.push((part.clone(), self.request.len()));
        self.request.extend_from_slice(&raw[part]);
    }

    /// Ranges of the first request, as ranges of this one. What they cover of
    /// the chunks' own lines is gone; one that covers nothing else too.
    pub fn ranges(&self, ranges: &[(usize, usize)]) -> Vec<(usize, usize)> {
        let moved = |&(from, to): &(usize, usize)| {
            let mut out: Option<(usize, usize)> = None;
            for (was, now) in &self.kept {
                let (start, end) = (from.max(was.start), to.min(was.end));
                // An empty range is a place, which may be at either edge.
                if start > end || (start == end && from != to) {
                    continue;
                }
                let (start, end) = (now + start - was.start, now + end - was.start);
                out = Some(out.map_or((start, end), |(first, _)| (first, end)));
            }
            out
        };
        ranges.iter().filter_map(moved).collect()
    }
}

/// `raw` with its body in one piece; `raw` itself when it is that already, or
/// cannot be read.
pub fn plain_body(raw: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    match Body::of(raw) {
        Body::Chunked(plain) => plain.request.into(),
        _ => raw.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHUNKED: &str = "POST /a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nX-Odd:  kept \r\nContent-Length: 3\r\n\r\n5\r\n{\"a\":\r\n3;x=y\r\n12}\r\n0\r\nTrailer: t\r\n\r\n";
    const PLAIN: &str =
        "POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 8\r\nX-Odd:  kept \r\n\r\n{\"a\":12}";

    fn text(raw: &str) -> String {
        String::from_utf8(plain_body(raw.as_bytes()).into_owned()).unwrap()
    }

    #[test]
    fn a_chunked_body_is_put_in_one_piece_and_the_rest_keeps_its_bytes() {
        assert_eq!(text(CHUNKED), PLAIN);
        assert_eq!(text(PLAIN), PLAIN);
        let empty = "POST / HTTP/1.1\r\nTransfer-Encoding: Chunked\r\n\r\n0\r\n\r\n";
        assert_eq!(text(empty), "POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    }

    #[test]
    fn what_cannot_be_read_stays_as_it_is() {
        for (coding, body) in [
            ("chunked", "5\r\nab"),
            ("chunked", "zz\r\n\r\n"),
            ("gzip, chunked", "1\r\nx\r\n0\r\n\r\n"),
        ] {
            let raw = format!("POST / HTTP/1.1\r\nTransfer-Encoding: {coding}\r\n\r\n{body}");
            assert!(matches!(Body::of(raw.as_bytes()), Body::Unreadable));
            assert_eq!(text(&raw), raw);
        }
    }

    #[test]
    fn a_chosen_range_covers_the_same_text() {
        let Body::Chunked(plain) = Body::of(CHUNKED.as_bytes()) else {
            panic!("it is chunked");
        };
        let moved = |what: &str| {
            let at = CHUNKED.find(what).unwrap();
            let ranges = plain.ranges(&[(at, at + what.len())]);
            let of = |(from, to): (usize, usize)| {
                String::from_utf8_lossy(&plain.request[from..to]).into_owned()
            };
            ranges.into_iter().map(of).collect::<Vec<_>>()
        };
        assert_eq!(moved("/a"), ["/a"]);
        assert_eq!(moved("kept"), ["kept"]);
        assert_eq!(moved("12"), ["12"]);
        assert_eq!(moved("\"a\":\r\n3;x=y\r\n12"), ["\"a\":12"]);
        assert!(moved("3;x=y").is_empty());
        // A place between two bytes stays one.
        let at = CHUNKED.find("12}").unwrap() + 1;
        let now = PLAIN.find("12}").unwrap() + 1;
        assert_eq!(plain.ranges(&[(at, at)]), [(now, now)]);
    }
}
