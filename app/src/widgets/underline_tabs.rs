//! #517: Burp's sub-tab strip (plain labels, an orange underline on the
//! active one) as a widget.

use crate::theme;
use eframe::egui;
use egui::FontId;

/// A row of tabs. A click on a tab selects it: the bound index changes and
/// the response is marked changed when the selection moved, and reads as
/// clicked for any tab click (the current one included). Each tab is a
/// `Tab` for AccessKit, named by its label, with its selected state.
pub(crate) struct UnderlineTabs<'a> {
    labels: &'a [&'a str],
    current: &'a mut usize,
    size: f32,
}

impl<'a> UnderlineTabs<'a> {
    pub(crate) fn new(labels: &'a [&'a str], current: &'a mut usize) -> Self {
        Self {
            labels,
            current,
            size: 13.0,
        }
    }

    /// The label font size (13 by default); the strip is 16 px taller.
    pub(crate) fn size(mut self, size: f32) -> Self {
        self.size = size;
        self
    }
}

impl egui::Widget for UnderlineTabs<'_> {
    fn ui(self, ui: &mut egui::Ui) -> egui::Response {
        let Self {
            labels,
            current,
            size,
        } = self;
        let r = ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            let mut all: Option<egui::Response> = None;
            let mut picked = None;
            for (i, label) in labels.iter().enumerate() {
                let sel = i == *current;
                let galley = ui.painter().layout_no_wrap(
                    label.to_string(),
                    FontId::proportional(size),
                    if sel {
                        theme::tab_label_ink(true)
                    } else {
                        theme::ink_dim()
                    },
                );
                let w = galley.size().x + 30.0;
                let (rect, resp) =
                    ui.allocate_exact_size(egui::vec2(w, size + 16.0), egui::Sense::click());
                // Painted by hand, so name it for accessibility / UI automation.
                resp.widget_info(|| {
                    egui::WidgetInfo::selected(egui::accesskit::Role::Tab, true, sel, *label)
                });
                if resp.hovered() && !sel {
                    ui.painter().rect_filled(rect, 0.0, theme::tab_hover());
                }
                let pos = egui::pos2(rect.left() + 15.0, rect.center().y - galley.size().y / 2.0);
                ui.painter().galley(pos, galley, theme::ink());
                let thick = theme::tab_underline();
                if sel && thick > 0.0 {
                    let y = theme::tab_underline_y(rect, thick);
                    ui.painter().line_segment(
                        [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
                        egui::Stroke::new(thick, theme::accent_strong()),
                    );
                }
                if resp.clicked() {
                    picked = Some(i);
                }
                all = Some(match all {
                    Some(a) => a.union(resp),
                    None => resp,
                });
            }
            (all, picked)
        });
        let (all, picked) = r.inner;
        let mut resp = all.unwrap_or(r.response);
        if let Some(i) = picked
            && i != *current
        {
            *current = i;
            resp.mark_changed();
        }
        resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A click on another tab selects it and reports a change; a click on
    /// the current tab is a click with no change, as the old helper's
    /// callers expect (it returned the index for any tab click).
    #[test]
    fn a_click_selects_a_tab() {
        let labels = ["One", "Two", "Three"];
        let ctx = egui::Context::default();
        let mut current = 0;
        let mut rect = egui::Rect::NOTHING;
        crate::widgets::test_click::click_at(&ctx, egui::pos2(-50.0, -50.0), |ui| {
            rect = ui.add(UnderlineTabs::new(&labels, &mut current)).rect;
        });
        // The strip is three tabs wide; aim inside the last third.
        let third = egui::pos2(rect.right() - 10.0, rect.center().y);
        let (mut clicked, mut changed) = (false, false);
        crate::widgets::test_click::click_at(&ctx, third, |ui| {
            let r = ui.add(UnderlineTabs::new(&labels, &mut current));
            clicked |= r.clicked();
            changed |= r.changed();
        });
        assert_eq!(current, 2);
        assert!(clicked && changed);
        let (mut clicked, mut changed) = (false, false);
        crate::widgets::test_click::click_at(&ctx, third, |ui| {
            let r = ui.add(UnderlineTabs::new(&labels, &mut current));
            clicked |= r.clicked();
            changed |= r.changed();
        });
        assert_eq!(current, 2);
        assert!(clicked && !changed, "the current tab: a click, no change");
    }
}
