//! #517: the on/off switch of the task cards, the Logger capture and the
//! display filters, as a widget instead of a closure painted inline.

use crate::theme;
use crate::theme::c;
use eframe::egui;

/// A pill-shaped on/off switch. A click flips the bound flag and marks the
/// response changed. AccessKit sees a `Switch` with the given name (default
/// "Toggle", which the UI automation suite looks for) and the state.
pub(crate) struct ToggleSwitch<'a> {
    on: &'a mut bool,
    name: &'a str,
}

impl<'a> ToggleSwitch<'a> {
    pub(crate) fn new(on: &'a mut bool) -> Self {
        Self { on, name: "Toggle" }
    }
}

impl egui::Widget for ToggleSwitch<'_> {
    fn ui(self, ui: &mut egui::Ui) -> egui::Response {
        let size = egui::vec2(24.0, 13.0);
        let (rect, mut resp) = ui.allocate_exact_size(size, egui::Sense::click());
        if resp.clicked() {
            *self.on = !*self.on;
            resp.mark_changed();
        }
        let state = *self.on;
        let name = self.name;
        resp.widget_info(|| {
            egui::WidgetInfo::selected(egui::accesskit::Role::Switch, true, state, name)
        });
        let t = ui.ctx().animate_bool(resp.id, state);
        let bg = if state {
            c(0x26649D)
        } else {
            theme::line_strong()
        };
        ui.painter().rect_filled(rect, rect.height() / 2.0, bg);
        let x = egui::lerp((rect.left() + 6.5)..=(rect.right() - 6.5), t);
        ui.painter()
            .circle_filled(egui::pos2(x, rect.center().y), 4.5, egui::Color32::WHITE);
        resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A click flips the flag once and the response reports the change.
    #[test]
    fn a_click_flips_the_switch() {
        let ctx = egui::Context::default();
        let mut on = false;
        let mut rect = egui::Rect::NOTHING;
        let mut changes = 0;
        // Lay out once to learn where the switch is.
        crate::widgets::test_click::click_at(&ctx, egui::pos2(-50.0, -50.0), |ui| {
            rect = ui.add(ToggleSwitch::new(&mut on)).rect;
        });
        assert!(!on);
        crate::widgets::test_click::click_at(&ctx, rect.center(), |ui| {
            if ui.add(ToggleSwitch::new(&mut on)).changed() {
                changes += 1;
            }
        });
        assert!(on, "the click turned the switch on");
        assert_eq!(changes, 1);
    }
}
