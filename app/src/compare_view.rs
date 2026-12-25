//! A comparison as it is drawn: the coloured text of its two sides, made
//! when the comparison or the way it is shown changes, not for every frame
//! (#1876).

use std::ops::{Deref, Range};
use std::sync::Arc;

use eframe::egui::{self, Color32, text::LayoutJob};
use webprobe_core::compare::{self, Comparison, Kind, Span};

use crate::row_cache::{RowCache, Same};
use crate::theme;

/// A finished comparison, shared and not copied.
#[derive(Clone, Debug, PartialEq)]
pub struct Made(Same<Comparison>);

impl From<Comparison> for Made {
    fn from(made: Comparison) -> Self {
        Made(Same(Arc::new(made)))
    }
}

impl Deref for Made {
    type Target = Comparison;
    fn deref(&self) -> &Comparison {
        &self.0.0
    }
}

/// How a comparison is shown.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Look {
    /// As a hex dump.
    pub hex: bool,
    /// Unprintable characters as dots, so that the runs of a byte compare
    /// keep their position.
    pub dots: bool,
    pub font_size: f32,
}

/// One side of a comparison.
#[derive(Default)]
pub struct Side {
    /// How many bytes were compared.
    pub len: usize,
    /// Where each difference starts, in shown characters. Changed runs next
    /// to each other are one difference.
    pub starts: Vec<usize>,
    /// The parts of `job` each difference is made of.
    parts: Vec<Range<usize>>,
    job: LayoutJob,
}

pub fn background(kind: Kind) -> Color32 {
    match kind {
        Kind::Same | Kind::Varies => Color32::TRANSPARENT,
        Kind::Modified => Color32::from_rgb(0x9F, 0xBB, 0xD4),
        Kind::Deleted => Color32::from_rgb(0xEE, 0x95, 0xA1),
        Kind::Added => Color32::from_rgb(0x9B, 0xCF, 0x88),
    }
}

fn dotted(text: &str) -> String {
    let dot = |c: char| c.is_control() && !matches!(c, '\n' | '\r' | '\t');
    text.chars()
        .map(|c| if dot(c) { '\u{b7}' } else { c })
        .collect()
}

impl Side {
    fn of(raw: &[Span], look: Look, ink: Color32) -> Side {
        let hexed;
        let spans = if look.hex {
            hexed = compare::hex_spans(raw);
            &hexed
        } else {
            raw
        };
        let mut side = Side {
            len: raw.iter().map(|span| span.raw.len()).sum(),
            ..Side::default()
        };
        let (mut at, mut in_difference) = (0, false);
        for (n, span) in spans.iter().enumerate() {
            let changed = !matches!(span.kind, Kind::Same | Kind::Varies);
            match side.parts.last_mut() {
                Some(parts) if changed && in_difference => parts.end = n + 1,
                _ if changed => {
                    side.starts.push(at);
                    side.parts.push(n..n + 1);
                }
                _ => {}
            }
            in_difference = changed;
            at += span.text.chars().count();
            let format = egui::TextFormat {
                font_id: egui::FontId::monospace(look.font_size),
                color: match span.kind {
                    Kind::Varies => theme::ink_faint(),
                    _ if changed => Color32::BLACK,
                    _ => ink,
                },
                background: background(span.kind),
                ..Default::default()
            };
            if look.dots && !look.hex {
                side.job.append(&dotted(&span.text), 0.0, format);
            } else {
                side.job.append(&span.text, 0.0, format);
            }
        }
        side
    }

    /// The text, wrapped at `width`, with difference `at` underlined.
    pub fn laid_out(&self, ui: &egui::Ui, width: f32, at: Option<usize>) -> Arc<egui::Galley> {
        let mut job = self.job.clone();
        if let Some(parts) = at.and_then(|at| self.parts.get(at)) {
            for section in &mut job.sections[parts.clone()] {
                section.format.underline = egui::Stroke::new(2.0, Color32::BLACK);
            }
        }
        job.wrap.max_width = width;
        ui.painter().layout_job(job)
    }
}

/// The side that has both items in one text.
pub const INLINE: usize = 2;

/// The two sides of the comparison a window shows, and its [`INLINE`] one.
#[derive(Default)]
pub struct Drawn([RowCache<(Made, Look, Color32), Side>; 3]);

impl Drawn {
    /// Side 0, 1 or [`INLINE`] of `made`.
    pub fn side(&mut self, side: usize, made: &Made, look: Look) -> Arc<Side> {
        let ink = theme::editor_colours().text;
        self.0[side].rows_for((made.clone(), look, ink), || match side {
            0 => Side::of(&made.left, look, ink),
            1 => Side::of(&made.right, look, ink),
            _ => Side::of(&compare::inline(made), look, ink),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: Look = Look {
        hex: false,
        dots: false,
        font_size: 12.0,
    };

    fn made(left: &[u8], right: &[u8]) -> Made {
        compare::compare(left, right, compare::Unit::Words).into()
    }

    #[test]
    fn a_side_knows_where_its_differences_are() {
        let made = made(b"one two three four", b"one 2 three 4");
        let side = Side::of(&made.left, TEXT, Color32::WHITE);
        assert_eq!(side.len, 18);
        assert_eq!(side.starts, [4, 14]);
        assert_eq!(side.job.text, "one two three four");
        for (parts, word) in side.parts.iter().zip(["two", "four"]) {
            let sections = &side.job.sections[parts.clone()];
            assert!(sections.iter().all(|s| s.format.color == Color32::BLACK));
            let text: String = made.left[parts.clone()]
                .iter()
                .map(|s| s.text.as_str())
                .collect();
            assert_eq!(text, word);
        }

        let hex = Side::of(&made.left, Look { hex: true, ..TEXT }, Color32::WHITE);
        assert_eq!((hex.len, hex.starts.len() >= 2), (18, true));
        assert!(hex.job.text.starts_with("00000000  6f 6e 65"));
        assert_eq!(dotted("a\u{0}b\tc\u{7f}\n"), "a\u{b7}b\tc\u{b7}\n");
    }

    #[test]
    fn inline_is_one_text_with_every_difference_in_it() {
        let mut drawn = Drawn::default();
        let side = drawn.side(INLINE, &made(b"one two three", b"one 2 three"), TEXT);
        assert_eq!(side.job.text, "one two2 three");
        assert_eq!(side.starts, [4], "both runs are one difference");
        let varies = compare::masked(
            &[b"at 1".to_vec(), b"at 2".to_vec()],
            &[b"at 3".to_vec(), b"at 4".to_vec()],
        );
        let side = drawn.side(INLINE, &varies.into(), TEXT);
        assert_eq!(side.job.text, "at 3");
        assert!(side.starts.is_empty(), "what varies is no difference");
    }

    #[test]
    fn a_side_is_made_once_for_a_comparison_and_a_look() {
        let mut drawn = Drawn::default();
        let first = made(b"a b", b"a c");
        let one = drawn.side(0, &first, TEXT);
        assert!(Arc::ptr_eq(&one, &drawn.side(0, &first, TEXT)));
        drawn.side(1, &first, TEXT);
        assert!(Arc::ptr_eq(&one, &drawn.side(0, &first, TEXT)));
        drawn.side(0, &first, Look { hex: true, ..TEXT });
        assert_eq!(drawn.0[0].rebuilds(), 2);
        // The same bytes compared again are another comparison.
        drawn.side(0, &made(b"a b", b"a c"), Look { hex: true, ..TEXT });
        assert_eq!(drawn.0[0].rebuilds(), 3);
        assert_eq!(drawn.0[1].rebuilds(), 1);
    }
}
