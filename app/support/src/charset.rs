//! Text of an HTTP message for display, in the charset the message uses.
//!
//! The tools hold messages as bytes; the viewers need text. A page in
//! Shift_JIS, windows-1251 or ISO-8859-1 read as UTF-8 is a row of
//! replacement characters. The charset is taken, in order, from the
//! `Content-Type` header, from a `<meta>` declaration in the body, and from
//! detection (`chardetng`, Firefox's detector); decoding is `encoding_rs`.
//! Only the body is decoded: the head is ASCII by construction.

use std::borrow::Cow;

/// Bytes of the body looked at for a `<meta>` charset and for detection.
const SNIFF_BYTES: usize = 64 * 1024;

fn head_end(raw: &[u8]) -> Option<usize> {
    let from = crate::util::final_head_offset(raw);
    raw[from..]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| from + i + 4)
}

/// The value after `charset=` in `text` (quotes and a trailing `;` dropped).
fn charset_label(text: &str) -> Option<&str> {
    let lower = text.to_ascii_lowercase();
    let at = lower.find("charset")? + "charset".len();
    let rest = text[at..].trim_start();
    let rest = rest.strip_prefix('=')?.trim_start();
    let rest = rest.trim_start_matches(['"', '\'']);
    let end = rest
        .find(|c: char| {
            c == '"' || c == '\'' || c == ';' || c == '>' || c == '/' || c.is_whitespace()
        })
        .unwrap_or(rest.len());
    (end > 0).then(|| &rest[..end])
}

/// The charset the message declares: its `Content-Type` header, else a
/// `<meta charset>` / `<meta http-equiv>` near the top of the body.
pub fn declared(raw: &[u8]) -> Option<&'static encoding_rs::Encoding> {
    let split = head_end(raw).unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]);
    let from_header = head
        .lines()
        .skip(1)
        .filter(|l| {
            l.split_once(':')
                .is_some_and(|(n, _)| n.trim().eq_ignore_ascii_case("content-type"))
        })
        .find_map(|l| charset_label(l))
        .and_then(|label| encoding_rs::Encoding::for_label(label.as_bytes()));
    if from_header.is_some() {
        return from_header;
    }
    let body = &raw[split..];
    let top = String::from_utf8_lossy(&body[..body.len().min(4096)]);
    let lower = top.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find("<meta") {
        let start = from + i;
        let end = lower[start..].find('>').map_or(lower.len(), |e| start + e);
        if let Some(enc) = charset_label(&top[start..end])
            .and_then(|label| encoding_rs::Encoding::for_label(label.as_bytes()))
        {
            return Some(enc);
        }
        from = end;
    }
    None
}

/// The message as text. Valid UTF-8 is returned as it is; otherwise the body
/// is decoded with the declared charset, or a detected one.
pub fn message_text(raw: &[u8]) -> Cow<'_, str> {
    if let Ok(text) = std::str::from_utf8(raw) {
        return Cow::Borrowed(text);
    }
    let split = head_end(raw).unwrap_or(0);
    let (head, body) = raw.split_at(split);
    let encoding = declared(raw).unwrap_or_else(|| {
        let mut detector = chardetng::EncodingDetector::new(chardetng::Iso2022JpDetection::Deny);
        let sample = &body[..body.len().min(SNIFF_BYTES)];
        detector.feed(sample, sample.len() == body.len());
        detector.guess(None, chardetng::Utf8Detection::Allow)
    });
    let (text, _, _) = encoding.decode(body);
    Cow::Owned(format!("{}{}", String::from_utf8_lossy(head), text))
}

/// How the message panes read a body's characters (Settings > User interface
/// > Message editor > Character sets).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisplayCharset<'a> {
    /// UTF-8, whatever the message says.
    PlatformDefault,
    /// From the headers, a `<meta>` declaration or detection.
    FromHeaders,
    /// One character per byte.
    RawBytes,
    /// A named character set; an unknown name reads as [`Self::FromHeaders`].
    Named(&'a str),
}

/// The character sets offered by name.
pub const NAMED_CHARSETS: &[&str] = &[
    "UTF-8",
    "UTF-16LE",
    "UTF-16BE",
    "windows-1250",
    "windows-1251",
    "windows-1252",
    "windows-1253",
    "windows-1254",
    "windows-1255",
    "windows-1256",
    "windows-1257",
    "windows-1258",
    "windows-874",
    "ISO-8859-2",
    "ISO-8859-5",
    "ISO-8859-7",
    "ISO-8859-15",
    "KOI8-R",
    "KOI8-U",
    "IBM866",
    "macintosh",
    "Shift_JIS",
    "EUC-JP",
    "ISO-2022-JP",
    "EUC-KR",
    "GBK",
    "gb18030",
    "Big5",
];

/// [`message_text`] with the reader's choice of character set.
pub fn display_text<'a>(raw: &'a [u8], how: DisplayCharset<'_>) -> Cow<'a, str> {
    match how {
        DisplayCharset::FromHeaders => message_text(raw),
        DisplayCharset::PlatformDefault => String::from_utf8_lossy(raw),
        DisplayCharset::RawBytes => Cow::Owned(raw.iter().map(|&b| char::from(b)).collect()),
        DisplayCharset::Named(label) => match encoding_rs::Encoding::for_label(label.as_bytes()) {
            Some(encoding) => {
                let (head, body) = raw.split_at(head_end(raw).unwrap_or(0));
                let (text, _, _) = encoding.decode(body);
                Cow::Owned(format!("{}{}", String::from_utf8_lossy(head), text))
            }
            None => message_text(raw),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(content_type: &str, body: &[u8]) -> Vec<u8> {
        let mut raw =
            format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n\r\n").into_bytes();
        raw.extend_from_slice(body);
        raw
    }

    #[test]
    fn the_chosen_character_set_decides_how_a_body_reads() {
        // "П" in windows-1251, in a message that says otherwise.
        let raw = response("text/plain; charset=iso-8859-1", &[0xCF]);
        let read = |how| display_text(&raw, how).into_owned();
        assert!(read(DisplayCharset::Named("windows-1251")).ends_with('П'));
        assert!(read(DisplayCharset::FromHeaders).ends_with('Ï'));
        assert!(read(DisplayCharset::RawBytes).ends_with('Ï'));
        assert!(read(DisplayCharset::PlatformDefault).ends_with('\u{fffd}'));
        assert_eq!(
            read(DisplayCharset::Named("no-such-set")),
            read(DisplayCharset::FromHeaders)
        );
        for name in NAMED_CHARSETS {
            assert!(
                encoding_rs::Encoding::for_label(name.as_bytes()).is_some(),
                "{name}"
            );
        }
    }

    #[test]
    fn utf8_is_borrowed_unchanged() {
        let raw = response("text/html", "héllo".as_bytes());
        assert!(matches!(message_text(&raw), Cow::Borrowed(_)));
    }

    #[test]
    fn header_charset_decodes_the_body() {
        // "Привет" in windows-1251.
        let body = [0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2];
        let raw = response("text/html; charset=windows-1251", &body);
        assert!(message_text(&raw).ends_with("Привет"));
        let quoted = response("text/html; Charset=\"WINDOWS-1251\"", &body);
        assert!(message_text(&quoted).ends_with("Привет"));
    }

    #[test]
    fn meta_charset_is_used_when_the_header_has_none() {
        // "日本" in Shift_JIS after the declaration.
        let mut body = b"<html><head><meta charset=\"shift_jis\"></head>".to_vec();
        body.extend_from_slice(&[0x93, 0xFA, 0x96, 0x7B]);
        let raw = response("text/html", &body);
        assert!(message_text(&raw).ends_with("日本"));
        let mut old =
            b"<meta http-equiv=\"Content-Type\" content=\"text/html; charset=Shift_JIS\">".to_vec();
        old.extend_from_slice(&[0x93, 0xFA, 0x96, 0x7B]);
        assert!(message_text(&response("text/html", &old)).ends_with("日本"));
    }

    #[test]
    fn undeclared_latin1_is_detected_not_replaced() {
        // "café déjà vu, señor" in ISO-8859-1 / windows-1252.
        let body = b"caf\xe9 d\xe9j\xe0 vu, se\xf1or. Le gar\xe7on a mang\xe9 la cr\xe8me.";
        let text = message_text(&response("text/plain", body)).into_owned();
        assert!(text.contains("café déjà vu, señor"), "{text}");
        assert!(!text.contains('\u{fffd}'));
    }

    #[test]
    fn head_stays_intact_and_binary_never_panics() {
        let raw = response("image/png", &[0x89, b'P', b'N', b'G', 0xff, 0x00, 0xfe]);
        let text = message_text(&raw);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n"));
        let _ = message_text(&[0xff, 0xfe, 0xfd]);
        let _ = message_text(b"");
    }
}
