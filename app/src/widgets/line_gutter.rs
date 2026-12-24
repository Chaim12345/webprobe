//! #517: the message editor's line-number gutter as a widget: one number
//! per logical line, on the row where the line starts (a wrapped line
//! keeps one number), right-aligned against a 1px border.

use crate::theme;
use eframe::egui;

/// Width of the gutter for a text of `lines` lines: room for the widest
/// number plus margins.
pub(crate) fn gutter_width(lines: usize) -> f32 {
    12.0 + 8.0 * (lines.max(1).to_string().len() as f32)
}

/// (line number, row top) for each row that starts a logical line, from
/// the rows' tops and whether each ends with a newline.
fn line_starts(rows: impl IntoIterator<Item = (f32, bool)>) -> Vec<(usize, f32)> {
    let mut out = Vec::new();
    let mut new_line = true;
    for (top, ends_with_newline) in rows {
        if new_line {
            out.push((out.len() + 1, top));
        }
        new_line = ends_with_newline;
    }
    out
}

/// How far below the top of a row of `text` its number in `number` goes, for
/// both to stand on one baseline.
pub(crate) fn baseline_drop(ui: &egui::Ui, text: &egui::FontId, number: &egui::FontId) -> f32 {
    let baseline = |font: &egui::FontId| {
        ui.painter()
            .layout_no_wrap("0".into(), font.clone(), egui::Color32::PLACEHOLDER)
            .rows
            .first()
            .and_then(|r| r.glyphs.first().map(|g| r.pos.y + g.pos.y))
            .unwrap_or(0.0)
    };
    baseline(text) - baseline(number)
}

/// Paint the numbers for `galley` (drawn at `galley_pos`) into the gutter
/// `rect`, whose number column is `width` wide, and the border after it.
pub(crate) fn paint_line_numbers(
    ui: &egui::Ui,
    rect: egui::Rect,
    width: f32,
    galley: &egui::Galley,
    galley_pos: egui::Pos2,
) {
    let ec = theme::editor_colours();
    let font = egui::FontId::monospace(theme::mono_size() - 1.0);
    let drop = baseline_drop(ui, &egui::FontId::monospace(theme::mono_size()), &font);
    let rows = galley
        .rows
        .iter()
        .map(|r| (r.rect().top(), r.ends_with_newline));
    let shown = ui.clip_rect().y_range().expand(font.size * 2.0);
    for (n, top) in line_starts(rows) {
        if !shown.contains(galley_pos.y + top) {
            continue;
        }
        ui.painter().text(
            egui::pos2(rect.left() + width - 2.0, galley_pos.y + top + drop),
            egui::Align2::RIGHT_TOP,
            n.to_string(),
            font.clone(),
            ec.line_numbers,
        );
    }
    ui.painter().vline(
        rect.left() + width + 2.0,
        rect.y_range(),
        egui::Stroke::new(1.0, ec.gutter_border),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wrapped_line_keeps_one_number() {
        // Line 1 wraps onto a second row; line 2 is one row; line 3 is empty.
        let rows = [(0.0, false), (16.0, true), (32.0, true), (48.0, false)];
        assert_eq!(line_starts(rows), vec![(1, 0.0), (2, 32.0), (3, 48.0)]);
    }

    #[test]
    fn the_gutter_widens_with_the_digit_count() {
        assert_eq!(gutter_width(0), gutter_width(1));
        assert_eq!(gutter_width(9), 20.0);
        assert_eq!(gutter_width(10), 28.0);
        assert_eq!(gutter_width(1000), 44.0);
    }

    /// Painting over a real galley numbers each logical line once.
    #[test]
    fn numbers_follow_the_galley_rows() {
        let ctx = egui::Context::default();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            let galley = ui.painter().layout_no_wrap(
                "GET / HTTP/1.1\nHost: a\n\nbody".into(),
                egui::FontId::monospace(12.0),
                egui::Color32::WHITE,
            );
            let rows = galley
                .rows
                .iter()
                .map(|r| (r.rect().top(), r.ends_with_newline));
            assert_eq!(line_starts(rows).len(), 4);
            let rect = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(30.0, 100.0));
            paint_line_numbers(ui, rect, gutter_width(4), &galley, egui::pos2(30.0, 0.0));
        })
        .drop_without_applying_deltas();
    }
}
