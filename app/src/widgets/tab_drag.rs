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

/// The move a release makes: dropping a tab on itself, or on nothing, moves
/// nothing.
pub(crate) fn resolve(from: usize, to: Option<usize>) -> Option<(usize, usize)> {
    to.filter(|t| *t != from).map(|t| (from, t))
}

/// One frame of a drag across a plain strip of tabs (no overflow menu): the
/// tab under the pointer, other than the dragged one, gets the drop line.
/// Returns that target.
pub(crate) fn strip_target(ui: &egui::Ui, rects: &[egui::Rect], from: usize) -> Option<usize> {
    let target = tab_under(rects, drag_pointer(ui)).filter(|t| *t != from);
    if let Some(t) = target {
        drop_line(ui, rects[t], from, t);
    }
    target
}

/// On the frame the pointer is released, end the drag (`drag_from` cleared)
/// and return the move to apply, if any. Shared by the top tool tabs and the
/// Repeater tabs (#517 DraggableTabBar).
pub(crate) fn release(
    ui: &egui::Ui,
    drag_from: &mut Option<usize>,
    to: Option<usize>,
) -> Option<(usize, usize)> {
    let from = (*drag_from)?;
    if !ui.input(|i| i.pointer.any_released()) {
        return None;
    }
    *drag_from = None;
    resolve(from, to)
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

    #[test]
    fn a_drop_on_itself_or_nowhere_moves_nothing() {
        assert_eq!(resolve(2, Some(2)), None);
        assert_eq!(resolve(2, None), None);
        assert_eq!(resolve(2, Some(0)), Some((2, 0)));
    }
}
