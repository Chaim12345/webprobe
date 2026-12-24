//! Payloads that are bytes, not text, inside the `String`s payloads travel in.
//!
//! A payload is text and goes out as UTF-8. The bit flipper, the character
//! frobber, character blocks and the decoding rules also make single bytes of
//! 0x80 and up, which no text has. Such a byte `b` is carried as the character
//! U+10FE00 + `b` (the last private-use plane, which has no use of its own in
//! web traffic), so that it keeps its place in lists, rules, results and
//! project files, and [`to_bytes`] puts the one byte on the wire.

use std::borrow::Cow;

const BASE: u32 = 0x10_FE00;

/// The byte `c` carries, when it carries one.
pub fn byte_of(c: char) -> Option<u8> {
    u8::try_from((c as u32).checked_sub(BASE)?)
        .ok()
        .filter(|b| !b.is_ascii())
}

/// The character that carries byte `b`: itself below 0x80.
fn char_of(b: u8) -> char {
    if b.is_ascii() {
        b as char
    } else {
        char::from_u32(BASE + u32::from(b)).unwrap_or('?')
    }
}

/// `bytes` as a payload that is sent as exactly these bytes.
pub fn from_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char_of(b)).collect()
}

/// Bytes read from a file: text where they are UTF-8, bytes where not.
pub fn from_wire(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        Err(_) => bytes
            .utf8_chunks()
            .map(|c| format!("{}{}", c.valid(), from_bytes(c.invalid())))
            .collect(),
    }
}

/// Whether a payload carries bytes. Their UTF-8 form starts with 0xF4.
pub fn has_bytes(s: &str) -> bool {
    s.as_bytes().contains(&0xF4) && s.chars().any(|c| byte_of(c).is_some())
}

/// What a payload is on the wire: its bytes as they are, its text as UTF-8.
pub fn to_bytes(s: &str) -> Cow<'_, [u8]> {
    if !has_bytes(s) {
        return Cow::Borrowed(s.as_bytes());
    }
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        match byte_of(c) {
            Some(b) => out.push(b),
            None => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    Cow::Owned(out)
}

/// A payload as Burp shows it and as its rules see it: one Latin-1 character
/// for a byte (`é` for 0xE9).
pub fn shown(s: &str) -> Cow<'_, str> {
    if !has_bytes(s) {
        return Cow::Borrowed(s);
    }
    Cow::Owned(
        s.chars()
            .map(|c| byte_of(c).map_or(c, char::from))
            .collect(),
    )
}

/// The other way round: every Latin-1 character of 0x80 and up as its byte.
pub fn from_shown(s: &str) -> String {
    s.chars()
        .map(|c| match u8::try_from(c as u32) {
            Ok(b) => char_of(b),
            Err(_) => c,
        })
        .collect()
}

/// Run `f` on what a payload shows; a payload of bytes stays one.
pub fn on_shown(s: &str, f: impl FnOnce(&str) -> String) -> String {
    if has_bytes(s) {
        from_shown(&f(&shown(s)))
    } else {
        f(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_keeps_its_value_and_text_stays_utf8() {
        let all: Vec<u8> = (0..=255).collect();
        let carried = from_bytes(&all);
        assert_eq!(to_bytes(&carried).as_ref(), all);
        assert_eq!(from_shown(&shown(&carried)), carried);
        assert_eq!(shown(&from_bytes(b"a\xe9")), "a\u{e9}");
        for text in ["", "a", "\u{e9}", "\u{65e5}\u{1F600}", "\u{10FFFF}"] {
            assert!(!has_bytes(text));
            assert_eq!(to_bytes(text).as_ref(), text.as_bytes());
        }
        // Text next to a byte is still UTF-8.
        let mixed = format!("\u{65e5}{}", from_bytes(&[0xff]));
        assert_eq!(to_bytes(&mixed).as_ref(), b"\xe6\x97\xa5\xff");
    }
}
