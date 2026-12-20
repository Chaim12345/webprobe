//! #517: the frame of a Dashboard task card, shared by the built-in tasks
//! and the added live tasks. The caller draws the card's contents; the card
//! owns its frame, the selection stripe and its click area.

use crate::theme;
use crate::theme::c;
use eframe::egui;

/// A task card in the Tasks rail. A click on the card body (title,
/// subtitle, empty space) selects it; a click on a button or switch inside
/// goes to that control only. The card's click area is laid out before its
/// contents from last frame's size, so the controls drawn later sit on top
/// of it (egui hit-tests the last widget first) and the labels inside take
/// no clicks of their own. AccessKit sees a list item named by the title,
/// with its selected state, so UI automation can find a card by its title.
pub(crate) struct TaskCard<'a> {
    id: egui::Id,
    title: &'a str,
    selected: bool,
    width: f32,
}

impl<'a> TaskCard<'a> {
    pub(crate) fn new(id_salt: impl std::hash::Hash + std::fmt::Debug, title: &'a str) -> Self {
        Self {
            id: egui::Id::unique(("task-card", id_salt)),
            title,
            selected: false,
            width: 0.0,
        }
    }

    pub(crate) fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }

    /// The width of the contents, inside the card's margins.
    pub(crate) fn width(mut self, width: f32) -> Self {
        self.width = width;
        self
    }

    /// Draw the card around `add_contents`. The response is the card's
    /// click area: `clicked()` is a click on the card body.
    pub(crate) fn show(
        self,
        ui: &mut egui::Ui,
        add_contents: impl FnOnce(&mut egui::Ui),
    ) -> egui::Response {
        let rect_key = self.id.with("rect");
        let last = ui
            .data(|d| d.get_temp::<egui::Rect>(rect_key))
            .unwrap_or(egui::Rect::NOTHING);
        let click = ui.interact(last, self.id, egui::Sense::click());
        let (title, selected) = (self.title.to_owned(), self.selected);
        click.widget_info(|| {
            egui::WidgetInfo::selected(egui::accesskit::Role::ListItem, true, selected, &title)
        });
        let frame = egui::Frame::NONE
            .fill(if self.selected {
                c(0xEBF1F6)
            } else {
                theme::surface()
            })
            .stroke(egui::Stroke::new(1.0, theme::line()))
            .corner_radius(4.0)
            .inner_margin(egui::Margin::symmetric(14, 10))
            .outer_margin(egui::Margin::symmetric(8, 4));
        let width = self.width;
        let rect = frame
            .show(ui, |ui| {
                if width > 0.0 {
                    ui.set_width(width);
                }
                add_contents(ui)
            })
            .response
            .rect;
        if self.selected {
            ui.painter().vline(
                rect.right() - 2.0,
                rect.y_range(),
                egui::Stroke::new(4.0, c(0x26649D)),
            );
        }
        ui.data_mut(|d| d.insert_temp(rect_key, rect));
        click
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A click on the card body selects it; a click on a button inside the
    /// card runs the button and does not select the card.
    #[test]
    fn the_body_selects_the_card_and_a_button_inside_does_not() {
        let ctx = egui::Context::default();
        let draw = |ui: &mut egui::Ui,
                    card_clicks: &mut u32,
                    button_clicks: &mut u32,
                    rects: &mut (egui::Rect, egui::Rect)| {
            let resp = TaskCard::new(1, "1. Live passive crawl")
                .width(240.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.add(egui::Label::new("1. Live passive crawl").selectable(false));
                        let b = ui.button("Pause");
                        if b.clicked() {
                            *button_clicks += 1;
                        }
                        rects.1 = b.rect;
                    });
                    ui.add(egui::Label::new("Add links.").selectable(false));
                });
            rects.0 = resp.rect;
            if resp.clicked() {
                *card_clicks += 1;
            }
        };
        let (mut cards, mut buttons) = (0, 0);
        let mut rects = (egui::Rect::NOTHING, egui::Rect::NOTHING);
        crate::widgets::test_click::click_at(&ctx, egui::pos2(-50.0, -50.0), |ui| {
            draw(ui, &mut cards, &mut buttons, &mut rects)
        });
        let (card_rect, button_rect) = rects;
        assert!(card_rect.is_positive(), "the card learned its size");
        assert_eq!((cards, buttons), (0, 0));
        // Below the title row: the subtitle, a label that takes no clicks.
        let body = egui::pos2(card_rect.left() + 20.0, card_rect.bottom() - 18.0);
        crate::widgets::test_click::click_at(&ctx, body, |ui| {
            draw(ui, &mut cards, &mut buttons, &mut rects)
        });
        assert_eq!((cards, buttons), (1, 0), "the body click selected the card");
        crate::widgets::test_click::click_at(&ctx, button_rect.center(), |ui| {
            draw(ui, &mut cards, &mut buttons, &mut rects)
        });
        assert_eq!(
            (cards, buttons),
            (1, 1),
            "the button click stayed with the button"
        );
    }
}
