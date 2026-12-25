//! Edits made in a text editor, applied to the bytes the text stands for.
//!
//! An editor shows a message as text, with U+FFFD for bytes that are not
//! UTF-8. What it gives back has lost those bytes. The user changed one part
//! of the text; the bytes outside that part are taken from the original.

use std::borrow::Cow;

const UNREADABLE: char = '\u{fffd}';

/// The bytes that `count` bytes of the text of `original` stand for. The
/// count ends between two characters of the text.
fn bytes_of(original: &[u8], mut count: usize) -> usize {
    let mut at = 0;
    for chunk in original.utf8_chunks() {
        let valid = chunk.valid().len();
        if count <= valid {
            return at + count;
        }
        at += valid + chunk.invalid().len();
        count = count.saturating_sub(valid + UNREADABLE.len_utf8());
    }
    at
}

/// What each U+FFFD in the text of `bytes` stands for, in order.
fn unreadable(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes.utf8_chunks().flat_map(|chunk| {
        // The character itself may be in the message too.
        let typed = chunk.valid().matches(UNREADABLE).map(str::as_bytes);
        typed.chain(Some(chunk.invalid()).filter(|i| !i.is_empty()))
    })
}

/// The part that differs between the text of an original and its edit.
struct Edit<'a> {
    before: &'a [u8],
    replaced: &'a [u8],
    with: &'a str,
    after: &'a [u8],
}

/// None when the text of `original` holds all of it.
fn edit<'a>(original: &'a [u8], edited: &'a str) -> Option<Edit<'a>> {
    let Cow::Owned(shown) = String::from_utf8_lossy(original) else {
        return None;
    };
    let same = |a: &mut dyn Iterator<Item = (u8, u8)>| a.take_while(|(a, b)| a == b).count();
    let mut front = same(&mut shown.bytes().zip(edited.bytes()));
    while !shown.is_char_boundary(front) {
        front -= 1;
    }
    let rest = shown.len().min(edited.len()) - front;
    let ends = shown.bytes().rev().zip(edited.bytes().rev());
    let mut back = same(&mut ends.take(rest));
    while !shown.is_char_boundary(shown.len() - back) {
        back -= 1;
    }
    let from = bytes_of(original, front);
    let to = bytes_of(original, shown.len() - back);
    Some(Edit {
        before: &original[..from],
        replaced: &original[from..to],
        with: &edited[front..edited.len() - back],
        after: &original[to..],
    })
}

/// `original` with the user's edit: `edited` is its text after the edit.
/// Bytes outside the edited part stay as they are. Inside it, U+FFFD stands
/// for the bytes it stood for as long as none was added or removed.
pub fn apply(original: &[u8], edited: &str) -> Vec<u8> {
    let Some(edit) = edit(original, edited) else {
        return edited.as_bytes().to_vec();
    };
    let mut out = edit.before.to_vec();
    let kept = edit.with.matches(UNREADABLE).count() == unreadable(edit.replaced).count();
    let mut units = unreadable(edit.replaced).filter(|_| kept);
    for (i, text) in edit.with.split(UNREADABLE).enumerate() {
        if i > 0 {
            let typed = UNREADABLE.encode_utf8(&mut [0; 4]).as_bytes().to_vec();
            out.extend(units.next().map_or(typed, <[u8]>::to_vec));
        }
        out.extend_from_slice(text.as_bytes());
    }
    out.extend_from_slice(edit.after);
    out
}

/// As [`apply`], for a text that need not come from `original`: only when
/// every U+FFFD in it is outside the edited part, so that each has the
/// bytes of its own place.
pub fn apply_around(original: &[u8], edited: &str) -> Option<Vec<u8>> {
    let edit = edit(original, edited)?;
    (!edit.with.contains(UNREADABLE))
        .then(|| [edit.before, edit.with.as_bytes(), edit.after].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    const UPLOAD: &[u8] = b"--b\r\nfilename=\"a.png\"\r\n\r\n\x89PNG\xff\xd8\x00\xe2\x82\r\n--b--";

    fn text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    #[test]
    fn an_edit_beside_binary_data_keeps_its_bytes() {
        let edited = text(UPLOAD).replace("a.png", "shell.php");
        let wanted: &[u8] =
            b"--b\r\nfilename=\"shell.php\"\r\n\r\n\x89PNG\xff\xd8\x00\xe2\x82\r\n--b--";
        assert_eq!(apply(UPLOAD, &edited), wanted);
        assert_eq!(apply_around(UPLOAD, &edited).as_deref(), Some(wanted));
        // Added at the end, and with nothing changed.
        assert_eq!(
            apply(UPLOAD, &(text(UPLOAD) + "x")),
            [UPLOAD, b"x"].concat()
        );
        assert_eq!(apply(UPLOAD, &text(UPLOAD)), UPLOAD);
    }

    #[test]
    fn edits_on_both_sides_of_binary_data_keep_its_bytes() {
        let edited = text(UPLOAD).replace("a.png", "b").replace("--b--", "--c--");
        let wanted: &[u8] = b"--b\r\nfilename=\"b\"\r\n\r\n\x89PNG\xff\xd8\x00\xe2\x82\r\n--c--";
        assert_eq!(apply(UPLOAD, &edited), wanted);
        // A text from somewhere else could read the same: not sure enough.
        assert_eq!(apply_around(UPLOAD, &edited), None);
    }

    #[test]
    fn an_edit_inside_binary_data_changes_only_that_place() {
        // ff is taken out, a character is put in its place.
        assert_eq!(
            apply(b"\x89a\xffb\xfe", "\u{fffd}aXb\u{fffd}"),
            b"\x89aXb\xfe"
        );
        assert_eq!(
            apply(b"\x89a\xffb\xfe", "\u{fffd}ab\u{fffd}"),
            b"\x89ab\xfe"
        );
        // Next to a character of several bytes that starts like another.
        assert_eq!(apply("é\u{0}".as_bytes(), "è\u{0}"), "è\u{0}".as_bytes());
        assert_eq!(apply(b"\xc3\xa9\xff", "\u{e8}\u{fffd}"), b"\xc3\xa8\xff");
    }

    #[test]
    fn a_replacement_character_in_the_message_stays_one() {
        let original = "\u{fffd}a".as_bytes();
        let with_byte = [original, b"\xff"].concat();
        assert_eq!(
            apply(&with_byte, "\u{fffd}b\u{fffd}"),
            ["\u{fffd}b".as_bytes(), b"\xff"].concat()
        );
        // One the user types is that character.
        assert_eq!(apply(b"a\xff", "\u{fffd}a\u{fffd}"), {
            let typed = "\u{fffd}a".as_bytes();
            [typed, b"\xff"].concat()
        });
        assert_eq!(apply(b"abc", "a\u{fffd}c"), "a\u{fffd}c".as_bytes());
    }

    /// Typing at each place of bytes of every kind.
    #[test]
    fn what_is_typed_anywhere_leaves_the_rest_alone() {
        let mut seed = 7u32;
        let original: Vec<u8> = (0..400)
            .map(|_| {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (seed >> 16) as u8
            })
            .collect();
        let shown = text(&original);
        for (at, _) in shown.char_indices() {
            let edited = format!("{}<>{}", &shown[..at], &shown[at..]);
            let out = apply(&original, &edited);
            assert_eq!(out.len(), original.len() + 2, "at {at}");
            assert_eq!(text(&out), edited, "at {at}");
            let i = out.windows(2).position(|w| w == b"<>").unwrap();
            assert_eq!([&out[..i], &out[i + 2..]].concat(), original, "at {at}");
        }
    }
}
