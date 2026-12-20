//! #517: Burp's editable Hex tab as a widget: an offset, 16 byte cells and
//! the ASCII column per row, with the rows virtualized so a large message
//! stays cheap. It changes nothing itself: [`HexGrid::show`] returns the
//! cells the user committed and the caller applies them to its message, so
//! the message pane keeps a binary body's real bytes (AR-09).

use crate::theme;
use eframe::egui::{self, FontId, RichText};

/// Bytes per row, as in Burp.
const ROW_BYTES: usize = 16;
const ROW_HEIGHT: f32 = 20.0;

pub(crate) struct HexGrid<'a> {
    id: egui::IdSalt,
    bytes: &'a [u8],
}

impl<'a> HexGrid<'a> {
    pub(crate) fn new(id_salt: impl egui::AsIdSalt, bytes: &'a [u8]) -> Self {
        Self {
            id: egui::IdSalt::new(id_salt),
            bytes,
        }
    }

    /// Draw the grid. Returns the cells committed this frame, as (index,
    /// new byte): a cell commits when it loses focus or on Enter, and a
    /// half-typed value survives frames. Index `bytes.len()` (the "+" cell
    /// after the last byte) appends one. An empty, unchanged or non-hex
    /// cell is not an edit.
    pub(crate) fn show(self, ui: &mut egui::Ui) -> Vec<(usize, u8)> {
        let font = FontId::monospace(theme::mono_size());
        let ec = theme::editor_colours();
        let base = ui.make_persistent_id(self.id);
        let bytes = self.bytes;
        let len = bytes.len();
        let rows = len / ROW_BYTES + 1;
        let buf_id = base.with("hex-cell");
        let mut editing: Option<(usize, String)> = ui.data(|d| d.get_temp(buf_id));
        let mut commits: Vec<(usize, String)> = Vec::new();
        // Both axes: in a narrow pane the ASCII column is reached by
        // scrolling sideways instead of being cut off.
        egui::ScrollArea::both()
            .id_salt(base.with("hex"))
            .auto_shrink([false, false])
            .show_rows(ui, ROW_HEIGHT, rows, |ui, range| {
                for r in range {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        ui.label(
                            RichText::new(format!("{:08x}", r * ROW_BYTES))
                                .font(font.clone())
                                .color(ec.line_numbers),
                        );
                        for col in 0..ROW_BYTES {
                            let i = r * ROW_BYTES + col;
                            if i > len {
                                ui.add_space(26.0);
                                continue;
                            }
                            let mut cell = match &editing {
                                Some((j, s)) if *j == i => s.clone(),
                                _ => bytes.get(i).map(|b| format!("{b:02x}")).unwrap_or_default(),
                            };
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut cell)
                                    .id(cell_id(base, i))
                                    .font(font.clone())
                                    .char_limit(2)
                                    .desired_width(22.0)
                                    .hint_text(if i == len { "+" } else { "" }),
                            );
                            if resp.gained_focus() {
                                // Typing overwrites the byte, as in Burp: the two
                                // digits are selected when the cell takes focus.
                                let mut st =
                                    egui::text_edit::TextEditState::load(ui.ctx(), resp.id)
                                        .unwrap_or_default();
                                st.cursor.set_char_range(Some(egui::text::CCursorRange::two(
                                    egui::text::CCursor::new(0),
                                    egui::text::CCursor::new(cell.chars().count()),
                                )));
                                st.store(ui.ctx(), resp.id);
                                // Focus moved here from another cell: that one's edit stands.
                                if let Some(other) = editing.take().filter(|(j, _)| *j != i) {
                                    commits.push(other);
                                }
                            }
                            if resp.changed() || resp.has_focus() {
                                editing = Some((i, cell));
                            }
                            if resp.lost_focus() && editing.as_ref().is_some_and(|(j, _)| *j == i) {
                                commits.extend(editing.take());
                            }
                        }
                        ui.add_space(8.0);
                        let row = &bytes[(r * ROW_BYTES).min(len)..((r + 1) * ROW_BYTES).min(len)];
                        ui.label(RichText::new(ascii(row)).font(font.clone()).color(ec.text));
                    });
                }
            });
        ui.data_mut(|d| match editing {
            Some(e) => {
                d.insert_temp(buf_id, e);
            }
            None => {
                d.remove::<(usize, String)>(buf_id);
            }
        });
        commits
            .into_iter()
            .filter_map(|(i, cell)| parse_cell(&cell, bytes.get(i).copied()).map(|b| (i, b)))
            .collect()
    }
}

/// The id of cell `i` under the grid's `base` id.
fn cell_id(base: egui::Id, i: usize) -> egui::Id {
    base.with(("hex", i))
}

/// The ASCII column of one row: printable bytes as themselves, the rest as '.'.
fn ascii(row: &[u8]) -> String {
    row.iter()
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

/// The byte a committed cell sets, when it is an edit of `current` (None:
/// the append cell).
fn parse_cell(cell: &str, current: Option<u8>) -> Option<u8> {
    let b = u8::from_str_radix(cell.trim(), 16).ok()?;
    (Some(b) != current).then_some(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cell_is_an_edit_only_when_it_is_hex_and_differs() {
        assert_eq!(parse_cell("41", Some(0x40)), Some(0x41));
        assert_eq!(parse_cell("Ff", Some(0)), Some(0xff));
        assert_eq!(
            parse_cell("5", Some(0)),
            Some(0x05),
            "one digit is a byte too"
        );
        assert_eq!(parse_cell("40", Some(0x40)), None, "unchanged");
        assert_eq!(parse_cell("", Some(0x40)), None, "emptied");
        assert_eq!(parse_cell("zz", Some(0x40)), None, "not hex");
        assert_eq!(
            parse_cell("00", None),
            Some(0),
            "the append cell takes any byte"
        );
    }

    #[test]
    fn the_ascii_column_dots_what_it_cannot_print() {
        assert_eq!(ascii(b"GET /\r\n\x00\xff ~"), "GET /.... ~");
    }

    /// Typing a value in a cell and pressing Enter commits it as an edit of
    /// that byte, and the grid's own bytes are left alone.
    #[test]
    fn typing_in_a_cell_and_enter_commits_the_byte() {
        let ctx = egui::Context::default();
        let bytes = b"ABC".to_vec();
        let mut edits = Vec::new();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 300.0));
        let frames: Vec<Vec<egui::Event>> = vec![
            vec![],
            vec![],
            vec![egui::Event::Text("7a".into())],
            vec![egui::Event::Key {
                key: egui::Key::Enter,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Default::default(),
            }],
            vec![],
        ];
        for (n, events) in frames.into_iter().enumerate() {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                focused: true,
                events,
                ..Default::default()
            };
            ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    if n == 1 {
                        // Focus the second byte's cell, as a click would.
                        let base = ui.make_persistent_id(egui::IdSalt::new("grid"));
                        ui.memory_mut(|m| m.request_focus(cell_id(base, 1)));
                    }
                    edits.extend(HexGrid::new("grid", &bytes).show(ui));
                });
            })
            .drop_without_applying_deltas();
        }
        assert_eq!(edits, vec![(1, 0x7a)]);
        assert_eq!(bytes, b"ABC");
    }
}
