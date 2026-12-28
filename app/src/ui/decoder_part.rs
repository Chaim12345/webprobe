//! A Decoder operation on the selected part of a stage, as in Burp: the part is
//! coloured, and what is around it goes to the next stage as it is. Also what
//! an edit does to the stages below it.

use eframe::egui::{self, Color32, text::LayoutJob};
use webprobe_core::byte_text;

/// From and to, in bytes of a stage.
pub(crate) type Part = (usize, usize);

/// `run` on the part of `input`, with what is around it left as it is. Also
/// gives where the result is.
pub(crate) fn on_part<E>(
    input: &[u8],
    part: Option<Part>,
    run: impl FnOnce(&[u8]) -> Result<Vec<u8>, E>,
) -> Result<(Vec<u8>, Part), E> {
    let whole = (0, input.len());
    let (from, to) = part
        .filter(|&(from, to)| input.get(from..to).is_some())
        .unwrap_or(whole);
    let made = run(&input[from..to])?;
    let at = (from, from + made.len());
    Ok(([&input[..from], &made, &input[to..]].concat(), at))
}

/// Where `part` of `old` is in `new`, which is `old` after one edit. None when
/// the edit took one end of it away.
pub(crate) fn part_after_edit(old: &[u8], new: &[u8], part: Part) -> Option<Part> {
    let same = |a: &mut dyn Iterator<Item = (&u8, &u8)>| a.take_while(|(x, y)| x == y).count();
    let before = same(&mut old.iter().zip(new));
    let after = same(&mut old[before..].iter().rev().zip(new[before..].iter().rev()));
    let gone = old.len() - before - after;
    let came = new.len() - before - after;
    let (from, to) = part;
    let part = if before >= from && before + gone <= to {
        (from, to - gone + came)
    } else if before + gone <= from {
        (from - gone + came, to - gone + came)
    } else if before >= to {
        part
    } else {
        return None;
    };
    (part.0 < part.1).then_some(part)
}

/// The text of a stage in its editor: the bytes as text, or as hex pairs.
#[derive(Clone, Copy)]
pub(crate) struct Shown<'a> {
    pub text: &'a str,
    pub hex: bool,
}

impl Shown<'_> {
    /// The bytes that the selected characters stand for. Half a hex pair
    /// counts as the whole byte.
    pub fn part_of(self, chars: std::ops::Range<usize>) -> Option<Part> {
        let at = |i: usize| (self.text.char_indices().nth(i)).map_or(self.text.len(), |(at, _)| at);
        let (from, to) = (at(chars.start), at(chars.end));
        let part = if self.hex {
            let digits = |to: usize| digits(&self.text[..to]).count();
            (digits(from) / 2, digits(to).div_ceil(2))
        } else {
            let len = |to: usize| byte_text::to_bytes(&self.text[..to]).len();
            (len(from), len(to))
        };
        (part.0 < part.1).then_some(part)
    }

    /// Where the text shows `part`.
    fn span_of(self, (from, to): Part) -> std::ops::Range<usize> {
        let len = self.text.len();
        if self.hex {
            let digit = |n: usize| digits(self.text).nth(n).unwrap_or(len);
            let end = to.checked_mul(2).and_then(|n| n.checked_sub(1));
            return digit(from * 2)..end.map_or(0, |n| (digit(n) + 1).min(len));
        }
        let at = |byte: usize| {
            if !byte_text::has_bytes(self.text) {
                return byte.min(len);
            }
            let mut wire = 0;
            for (at, c) in self.text.char_indices() {
                if wire >= byte {
                    return at;
                }
                wire += byte_text::byte_of(c).map_or(c.len_utf8(), |_| 1);
            }
            len
        };
        // A part chosen as hex can end inside a character.
        self.text.floor_char_boundary(at(from))..self.text.ceil_char_boundary(at(to))
    }

    /// The text with the bytes of each mark on its colour; a later mark is on
    /// top of an earlier one.
    pub fn job(self, font: egui::FontId, ink: Color32, marks: &[(Part, Color32)]) -> LayoutJob {
        let spans: Vec<_> = (marks.iter().map(|(part, c)| (self.span_of(*part), *c))).collect();
        let mut cuts: Vec<usize> = (spans.iter().flat_map(|(s, _)| [s.start, s.end])).collect();
        cuts.extend([0, self.text.len()]);
        cuts.sort_unstable();
        cuts.dedup();
        let mut job = LayoutJob::default();
        for w in cuts.windows(2) {
            let on = spans.iter().rev().find(|(s, _)| s.contains(&w[0]));
            let format = egui::TextFormat {
                background: on.map_or(Color32::TRANSPARENT, |(_, c)| *c),
                ..egui::TextFormat::simple(font.clone(), ink)
            };
            job.append(&self.text[w[0]..w[1]], 0.0, format);
        }
        if job.is_empty() {
            job.append("", 0.0, egui::TextFormat::simple(font, ink));
        }
        job
    }
}

/// Where the hex digits of `text` are.
fn digits(text: &str) -> impl Iterator<Item = usize> + '_ {
    (text.bytes().enumerate()).filter_map(|(i, b)| (!b.is_ascii_whitespace()).then_some(i))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_part_follows_an_edit() {
        let after = |new: &str| part_after_edit(b"id=QUJD;x", new.as_bytes(), (3, 7));
        assert_eq!(after("uid=QUJD;x"), Some((4, 8)), "typed before it");
        assert_eq!(after("QUJD;x"), Some((0, 4)), "taken away before it");
        assert_eq!(after("id=QUJD;xyz"), Some((3, 7)), "typed after it");
        assert_eq!(after("id=QUxxJD;x"), Some((3, 9)), "typed in it");
        assert_eq!(after("id=QD;x"), Some((3, 5)), "taken out of it");
        assert_eq!(after("id=;x"), None, "all of it");
        assert_eq!(after("idJD;x"), None, "over its start");
        assert_eq!(after("id=QUx"), None, "over its end");
    }

    #[test]
    fn the_text_around_a_part_stays() {
        let up = |b: &[u8]| Ok::<_, ()>([b, b].concat());
        assert_eq!(
            on_part(b"a-b-c", Some((2, 3)), up).unwrap(),
            (b"a-bb-c".to_vec(), (2, 4))
        );
        assert_eq!(on_part(b"ab", None, up).unwrap().0, b"abab");
        let gone = Some((5, 9));
        assert_eq!(on_part(b"ab", gone, up).unwrap().0, b"abab");
    }

    #[test]
    fn selected_characters_are_the_bytes_they_stand_for() {
        // "é", a lone byte 0xff, "x".
        let bytes = [0xc3, 0xa9, 0xff, b'x'];
        let text = byte_text::from_wire(&bytes);
        let shown = Shown {
            text: &text,
            hex: false,
        };
        assert_eq!(shown.part_of(0..1), Some((0, 2)));
        assert_eq!(shown.part_of(1..3), Some((2, 4)));
        assert_eq!(shown.part_of(1..1), None);
        assert_eq!(&text[shown.span_of((3, 4))], "x");
        let hex = Shown {
            text: "c3 a9\nff 78",
            hex: true,
        };
        assert_eq!(hex.part_of(1..4), Some((0, 2)), "half pairs count");
        assert_eq!(hex.part_of(5..11), Some((2, 4)));
        assert_eq!(&hex.text[hex.span_of((1, 3))], "a9\nff");
    }

    #[test]
    fn marks_cut_the_text_and_keep_all_of_it() {
        let shown = Shown {
            text: "id=QUJD;x",
            hex: false,
        };
        let (a, b) = (Color32::RED, Color32::BLUE);
        let job = shown.job(
            egui::FontId::monospace(12.0),
            Color32::BLACK,
            &[((3, 7), a), ((5, 9), b)],
        );
        assert_eq!(job.text, shown.text);
        let made: Vec<_> = (job.sections.iter())
            .map(|s| {
                (
                    &job.text[s.byte_range.start.0..s.byte_range.end.0],
                    s.format.background,
                )
            })
            .collect();
        let none = Color32::TRANSPARENT;
        assert_eq!(made, [("id=", none), ("QU", a), ("JD;x", b)]);
    }
}
