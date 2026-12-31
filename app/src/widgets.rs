//! #517: reusable, testable egui widgets for the hand-painted controls.
//! A top-level module that depends only on `theme`, so any view can use a
//! widget without joining the `ui` module cycle (the arch gate counts it).

mod hex_grid;
mod line_gutter;
mod row_menu;
mod search_bar;
mod settled;
mod severity_badge;
mod split_button;
mod splitter;
pub(crate) mod tab_drag;
mod task_card;
mod toggle_switch;
mod underline_tabs;
pub(crate) use hex_grid::HexGrid;
pub(crate) use line_gutter::{baseline_drop, gutter_width, paint_line_numbers};
pub(crate) use row_menu::{RowAct, RowMenu};
pub(crate) use search_bar::{SearchBar, SearchFields, SearchKey};
pub(crate) use settled::{settle, settled, typed, typing_ends};
pub(crate) use severity_badge::{Severity, SeverityBadge};
pub(crate) use split_button::SplitButton;
pub(crate) use splitter::{hsplitter, row_split_handle, vsplit_handle};
pub(crate) use task_card::TaskCard;
pub(crate) use toggle_switch::ToggleSwitch;
pub(crate) use underline_tabs::UnderlineTabs;

#[cfg(test)]
pub(crate) mod test_click {
    use eframe::egui;

    /// Run `draw` for one frame per event batch: the empty first frame lays
    /// the widget out, then a move, a press and a release at `at`.
    pub(crate) fn click_at(
        ctx: &egui::Context,
        at: egui::Pos2,
        mut draw: impl FnMut(&mut egui::Ui),
    ) {
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(400.0, 200.0));
        let press = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        for events in [
            vec![],
            vec![egui::Event::PointerMoved(at)],
            vec![press(true)],
            vec![press(false)],
        ] {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            };
            ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| draw(ui));
            })
            .drop_without_applying_deltas();
        }
    }
}
