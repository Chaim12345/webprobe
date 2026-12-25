//! What the encoded text under the pointer says, for the message views.

use webprobe_core::util;

/// Bytes looked at on each side of the pointer.
const REACH: usize = 8 * 1024;
/// Characters of decoded text shown.
const SHOWN: usize = 1500;
/// Encodings undone one after the other.
const LAYERS: usize = 4;
/// Shorter runs of Base64 or hex letters are words and numbers.
const SHORTEST: usize = 8;

/// The value around byte `at` of `line`, decoded, and the encodings undone.
/// None when nothing there is encoded.
pub fn decoded_at(line: &str, at: usize) -> Option<(String, String)> {
    decoded(value_at(line, at)?)
}

/// `value` decoded, and the encodings undone. None when it is not encoded.
pub fn decoded(value: &str) -> Option<(String, String)> {
    let mut text = value.to_string();
    let mut undone: Vec<&str> = Vec::new();
    while undone.len() < LAYERS {
        let Some((name, next)) = undo_one(&text) else {
            break;
        };
        undone.push(name);
        text = next;
    }
    if undone.is_empty() {
        return None;
    }
    if let Some((cut, _)) = text.char_indices().nth(SHOWN) {
        text.truncate(cut);
        text.push('…');
    }
    Some((undone.join(", then "), text))
}

/// The run of `line` around `at` that no separator of URLs, headers, cookies,
/// JSON or markup interrupts.
fn value_at(line: &str, at: usize) -> Option<&str> {
    let bytes = line.as_bytes();
    let separates = |b: &u8| {
        b.is_ascii_whitespace()
            || matches!(b, b'"' | b'\'' | b'<' | b'>' | b'&' | b'?')
            || matches!(
                b,
                b'=' | b';' | b',' | b':' | b'.' | b'(' | b')' | b'{' | b'}'
            )
            || matches!(b, b'[' | b']' | b'\\')
    };
    if bytes.get(at).is_none_or(separates) {
        return None;
    }
    let low = at.saturating_sub(REACH);
    let high = (at + REACH).min(bytes.len());
    let start = (bytes[low..at].iter().rposition(separates)).map_or(low, |i| low + i + 1);
    let mut end = (bytes[at..high].iter().position(separates)).map_or(high, |i| at + i);
    // The padding of Base64 belongs to it.
    while end < high && bytes[end] == b'=' && end < start + REACH {
        end += 1;
    }
    line.get(start..end)
}

fn undo_one(text: &str) -> Option<(&'static str, String)> {
    let bytes = text.as_bytes();
    let escaped = (bytes.windows(3))
        .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit());
    if escaped {
        return readable(util::url_decode_bytes(bytes)).map(|t| ("URL", t));
    }
    if bytes.len() < SHORTEST {
        return None;
    }
    if bytes.len().is_multiple_of(2) && bytes.iter().all(u8::is_ascii_hexdigit) {
        return readable(util::hex_decode(text).ok()?).map(|t| ("hex", t));
    }
    let bare = text.trim_end_matches('=');
    let base64 = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_');
    if text.len() - bare.len() > 2 || bare.len() % 4 == 1 || !bare.bytes().all(base64) {
        return None;
    }
    let mut standard = bare.replace('-', "+").replace('_', "/");
    while !standard.len().is_multiple_of(4) {
        standard.push('=');
    }
    readable(util::b64_decode(&standard).ok()?).map(|t| ("Base64", t))
}

/// The bytes as text, when all of it can be read.
fn readable(bytes: Vec<u8>) -> Option<String> {
    let text = String::from_utf8(bytes).ok()?;
    let shows = |c: char| !c.is_control() || matches!(c, '\n' | '\r' | '\t');
    (!text.is_empty() && text.chars().all(shows)).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(line: &str, under: &str) -> Option<(String, String)> {
        decoded_at(line, line.find(under).unwrap())
    }

    fn found(how: &str, text: &str) -> Option<(String, String)> {
        Some((how.into(), text.into()))
    }

    #[test]
    fn the_value_under_the_pointer_is_decoded_alone() {
        let line = "GET /a?q=a%20b&next=%2Fhome%3Fx%3D1 HTTP/1.1";
        assert_eq!(at(line, "%20"), found("URL", "a b"));
        assert_eq!(at(line, "home"), found("URL", "/home?x=1"));
        assert_eq!(at(line, "GET"), None);
        assert_eq!(at(line, "="), None, "a separator is no value");
        assert_eq!(decoded_at(line, line.len()), None);
        assert_eq!(decoded_at("", 0), None);
    }

    #[test]
    fn layers_are_undone_until_the_text_can_be_read() {
        // {"a":"b"} in Base64, its padding as URL escapes.
        let line = "Cookie: s=eyJhIjoiYiIsImMiOjF9Cg%3D%3D; t=1";
        assert_eq!(
            at(line, "eyJ"),
            found("URL, then Base64", "{\"a\":\"b\",\"c\":1}\n")
        );
        let jwt = "Authorization: Bearer eyJhbGciOiJub25lIn0.e30.";
        assert_eq!(at(jwt, "eyJ"), found("Base64", "{\"alg\":\"none\"}"));
        assert_eq!(at("id=48656c6c6f21", "4865"), found("hex", "Hello!"));
        assert_eq!(
            at("v=SGVsbG8gdGhlcmU=", "SGV"),
            found("Base64", "Hello there")
        );
    }

    #[test]
    fn words_numbers_and_bytes_are_left_alone() {
        for word in [
            "Mozilla",
            "1700000000",
            "deadbeef",
            "keep-alive",
            "text/html",
        ] {
            assert_eq!(at(word, word), None, "{word}");
        }
        assert_eq!(at("é%C3%A9é", "%C3"), found("URL", "ééé"));
        let long = format!("x={}", "%41".repeat(20_000));
        let (_, text) = decoded_at(&long, 30_000).unwrap();
        assert_eq!(text.chars().count(), SHOWN + 1);
    }
}
