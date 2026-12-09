//! #517: drag-and-drop reordering of a tab strip, shared by the top tool
//! tabs and the Repeater tabs: where the pointer is, which tab it is over,
//! and the orange line that marks where the dragged tab will land.

use crate::theme;
use crate::theme::c;
use eframe::egui;

/// Where the pointer is during a tab drag. On the release frame
/// `hover_pos` can be empty while `interact_pos` still holds the point.
pub(crate) fn drag_pointer(ui: &egui::Ui) -> Option<egui::Pos2> {
    ui.input(|i| i.pointer.hover_pos().or_else(|| i.pointer.interact_pos()))
}

/// The tab whose own rect holds the pointer. Matching x alone would also hit
/// the pane under the strip, and a release there would reorder the tabs.
pub(crate) fn tab_under(rects: &[egui::Rect], pointer: Option<egui::Pos2>) -> Option<usize> {
    let p = pointer?;
    rects.iter().position(|rect| rect.contains(p))
}

/// Orange line on the edge of a tab in a horizontal strip where tab `from`
/// lands when dropped at `to`: its right edge when moving right.
pub(crate) fn drop_line(ui: &egui::Ui, rect: egui::Rect, from: usize, to: usize) {
    let x = if to > from { rect.right() } else { rect.left() };
    ui.painter().vline(
        x,
        rect.y_range(),
        egui::Stroke::new(2.0_f32, c(theme::ORANGE_1)),
    );
}

/// Orange line on the top or bottom edge of a row in a vertical list (the
/// top bar's "»" menu).
pub(crate) fn drop_hline(ui: &egui::Ui, rect: egui::Rect, from: usize, to: usize) {
    let y = if to > from { rect.bottom() } else { rect.top() };
    // An open menu fades in, which would tint this marker. The tab strip's
    // line is solid orange, so this one is too.
    let mut painter = ui.painter().clone();
    painter.set_opacity(1.0);
    painter.hline(
        rect.x_range(),
        y,
        egui::Stroke::new(2.0_f32, c(theme::ORANGE_1)),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pointer over a tab finds it; a pointer below the strip, in the pane
    /// under a tab, finds none, so a release there does not reorder.
    #[test]
    fn only_a_pointer_on_the_tab_itself_is_a_drop_target() {
        let rects = [
            egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(80.0, 24.0)),
            egui::Rect::from_min_size(egui::pos2(82.0, 0.0), egui::vec2(80.0, 24.0)),
        ];
        assert_eq!(tab_under(&rects, Some(egui::pos2(100.0, 12.0))), Some(1));
        assert_eq!(tab_under(&rects, Some(egui::pos2(10.0, 12.0))), Some(0));
        assert_eq!(tab_under(&rects, Some(egui::pos2(100.0, 300.0))), None);
        assert_eq!(tab_under(&rects, None), None);
    }
}
