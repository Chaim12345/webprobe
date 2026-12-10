//! #517: Burp's split button (Proxy > Intercept's Forward and Drop): the
//! button runs the current mode, the arrow next to it picks the mode.

use eframe::egui;
use egui::RichText;

/// A button with a mode arrow. The button reads `single`, or `all` while
/// `all_mode` is set; the arrow opens a menu that sets the mode. The
/// returned response is the main button's, so `clicked()` means "run
/// it", never a click on the arrow.
pub(crate) struct SplitButton<'a> {
    icon: Option<&'a str>,
    single: &'a str,
    all: &'a str,
    all_mode: &'a mut bool,
    enabled: bool,
}

impl<'a> SplitButton<'a> {
    pub(crate) fn new(single: &'a str, all: &'a str, all_mode: &'a mut bool) -> Self {
        Self {
            icon: None,
            single,
            all,
            all_mode,
            enabled: true,
        }
    }

    /// An icon before the label.
    pub(crate) fn icon(mut self, icon: &'a str) -> Self {
        self.icon = Some(icon);
        self
    }

    /// Greys the main button out (the mode arrow stays usable, as in Burp).
    pub(crate) fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// The main button's label for the current mode.
    pub(crate) fn label(&self) -> String {
        let text = if *self.all_mode {
            self.all
        } else {
            self.single
        };
        match self.icon {
            Some(icon) => format!("{icon}  {text}"),
            None => text.to_string(),
        }
    }
}

impl egui::Widget for SplitButton<'_> {
    fn ui(self, ui: &mut egui::Ui) -> egui::Response {
        let label = self.label();
        let Self {
            single,
            all,
            all_mode,
            enabled,
            ..
        } = self;
        let main = ui.add_enabled(
            enabled,
            egui::Button::new(RichText::new(label).strong()).min_size(egui::vec2(140.0, 22.0)),
        );
        ui.menu_button(RichText::new("\u{25BE}").size(12.0), |ui| {
            if ui.selectable_label(!*all_mode, single).clicked() {
                *all_mode = false;
                ui.close();
            }
            if ui.selectable_label(*all_mode, all).clicked() {
                *all_mode = true;
                ui.close();
            }
        });
        main
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_label_follows_the_mode() {
        let mut all = false;
        assert_eq!(
            SplitButton::new("Drop", "Drop all", &mut all).label(),
            "Drop"
        );
        let mut all = true;
        assert_eq!(
            SplitButton::new("Forward", "Forward all", &mut all)
                .icon(">")
                .label(),
            ">  Forward all"
        );
    }

    /// A click on the button is the button's click and leaves the mode; a
    /// disabled button does not click.
    #[test]
    fn a_click_runs_the_button_and_keeps_the_mode() {
        for enabled in [true, false] {
            let ctx = egui::Context::default();
            let mut all = false;
            let mut rect = egui::Rect::NOTHING;
            crate::widgets::test_click::click_at(&ctx, egui::pos2(-50.0, -50.0), |ui| {
                rect = ui
                    .add(SplitButton::new("Drop", "Drop all", &mut all).enabled(enabled))
                    .rect;
            });
            let mut clicked = false;
            crate::widgets::test_click::click_at(&ctx, rect.center(), |ui| {
                clicked |= ui
                    .add(SplitButton::new("Drop", "Drop all", &mut all).enabled(enabled))
                    .clicked();
            });
            assert_eq!(clicked, enabled);
            assert!(!all, "the mode only changes from the arrow's menu");
        }
    }
}
