//! The right-click menu of a settings table's rows: enable or disable,
//! duplicate, move, copy, remove.
//!
//! These tables are grids of live fields, so a row is not one widget that
//! could carry a `context_menu`; one laid over the fields would take their
//! clicks. The row under the click is found by its place instead.

use eframe::egui::{self, Ui};

use crate::theme;

/// What a menu offers for the row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RowAct {
    Toggle,
    Duplicate,
    Up,
    Down,
    Remove,
}

impl RowAct {
    /// A list whose rows can be switched off and whose order matters.
    pub const RULES: &'static [RowAct] = &[
        RowAct::Toggle,
        RowAct::Duplicate,
        RowAct::Up,
        RowAct::Down,
        RowAct::Remove,
    ];
    /// A list whose rows can be switched off, in no particular order.
    pub const SWITCHED: &'static [RowAct] = &[RowAct::Toggle, RowAct::Duplicate, RowAct::Remove];
    /// Rows that are only there or not.
    pub const PLAIN: &'static [RowAct] = &[RowAct::Remove];
}

/// What was chosen, and for which row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Chosen {
    pub act: RowAct,
    pub row: usize,
}

impl Chosen {
    /// Do it to `rows`; `toggle` switches one row on or off. Returns the
    /// row to select afterwards, if there is one.
    pub fn apply<T: Clone>(self, rows: &mut Vec<T>, toggle: impl FnOnce(&mut T)) -> Option<usize> {
        let i = self.row;
        if i >= rows.len() {
            return None;
        }
        match self.act {
            RowAct::Toggle => toggle(&mut rows[i]),
            RowAct::Duplicate => {
                rows.insert(i + 1, rows[i].clone());
                return Some(i + 1);
            }
            RowAct::Up if i > 0 => {
                rows.swap(i, i - 1);
                return Some(i - 1);
            }
            RowAct::Down if i + 1 < rows.len() => {
                rows.swap(i, i + 1);
                return Some(i + 1);
            }
            RowAct::Up | RowAct::Down => {}
            RowAct::Remove => {
                rows.remove(i);
                return None;
            }
        }
        Some(i)
    }
}

/// The menu of one table: `row` after each row's last field, `show` after
/// the table.
pub(crate) struct RowMenu {
    id: egui::Id,
    opened: bool,
}

impl RowMenu {
    pub fn new(salt: impl std::hash::Hash + std::fmt::Debug) -> Self {
        RowMenu {
            id: egui::Id::unique("row_menu").with(salt),
            opened: false,
        }
    }

    /// Note a right-click on row `i`. Called inside the grid, after the
    /// row's last field and before `end_row`; `text` is what "Copy row"
    /// copies (leave passwords out).
    pub fn row(&mut self, ui: &Ui, i: usize, text: impl FnOnce() -> String) {
        if !ui.input(|input| input.pointer.secondary_clicked()) {
            return;
        }
        // In a grid the cursor stays at the row's top until `end_row`.
        let top = ui.cursor().top();
        let height = ui.spacing().interact_size.y + ui.spacing().item_spacing.y;
        let rect = egui::Rect::from_x_y_ranges(ui.min_rect().x_range(), top..=top + height);
        if ui.rect_contains_pointer(rect) {
            self.opened = true;
            ui.data_mut(|d| d.insert_temp(self.id, (i, text())));
        }
    }

    /// Show the open menu, if any, for a table of `len` rows.
    pub fn show(self, ui: &Ui, len: usize, acts: &[RowAct]) -> Option<Chosen> {
        let (row, text): (usize, String) = ui.data(|d| d.get_temp(self.id))?;
        if row >= len {
            return None;
        }
        let anchor = egui::PopupAnchor::PointerFixed;
        let mut chosen = None;
        egui::Popup::new(self.id, ui.ctx().clone(), anchor, ui.layer_id())
            .kind(egui::PopupKind::Menu)
            .layout(egui::Layout::top_down_justified(egui::Align::Min))
            .style(egui::containers::menu::menu_style)
            .gap(0.0)
            .open_memory(self.opened.then_some(egui::SetOpenCommand::Bool(true)))
            .show(|ui| {
                for &act in acts {
                    let (label, on) = match act {
                        RowAct::Toggle => ("Enable / disable", true),
                        RowAct::Duplicate => ("Duplicate", true),
                        RowAct::Up => ("Move up", row > 0),
                        RowAct::Down => ("Move down", row + 1 < len),
                        RowAct::Remove => ("Remove", true),
                    };
                    if act == RowAct::Remove {
                        if ui.button("Copy row").clicked() {
                            ui.ctx().copy_text(text.clone());
                            ui.close();
                        }
                        ui.separator();
                    }
                    let label = egui::RichText::new(label);
                    let label = if act == RowAct::Remove {
                        label.color(theme::bad())
                    } else {
                        label
                    };
                    if ui.add_enabled(on, egui::Button::new(label)).clicked() {
                        chosen = Some(Chosen { act, row });
                        ui.close();
                    }
                }
            });
        chosen
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_choice_changes_the_list_and_says_what_to_select() {
        let on = |row: &mut (char, bool)| row.1 = !row.1;
        let rows = || vec![('a', true), ('b', true), ('c', true)];
        let apply = |act, row| {
            let mut list = rows();
            let select = Chosen { act, row }.apply(&mut list, on);
            let names: String = list.iter().map(|r| r.0).collect();
            (names, list, select)
        };
        let (_, list, select) = apply(RowAct::Toggle, 1);
        assert_eq!((list[1], select), (('b', false), Some(1)));
        assert_eq!(apply(RowAct::Duplicate, 0).0, "aabc");
        assert_eq!(apply(RowAct::Up, 2).0, "acb");
        assert_eq!(apply(RowAct::Up, 0).0, "abc");
        assert_eq!(apply(RowAct::Down, 0).0, "bac");
        assert_eq!(apply(RowAct::Down, 2).0, "abc");
        assert_eq!(apply(RowAct::Remove, 1).0, "ac");
        // The list became shorter while the menu was open.
        assert_eq!(apply(RowAct::Remove, 9).0, "abc");
    }

    /// A right-click on the second row of a grid of text fields opens the
    /// menu for that row, and "Remove" there names it.
    #[test]
    fn a_right_click_on_a_row_opens_its_menu() {
        let ctx = egui::Context::default();
        let mut rows = ["one", "two", "three"].map(str::to_string);
        let mut chosen = None;
        let mut texts: Vec<(String, egui::Pos2)> = Vec::new();
        let mut run = |events: Vec<egui::Event>, texts: &mut Vec<(String, egui::Pos2)>| {
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(600.0, 400.0),
                )),
                events,
                ..Default::default()
            };
            let mut hit = None;
            let out = ctx.run_ui(raw, |ui| {
                let mut menu = RowMenu::new("test");
                egui::Grid::new("rows").show(ui, |ui| {
                    ui.label("Head");
                    ui.end_row();
                    for (i, row) in rows.iter_mut().enumerate() {
                        ui.text_edit_singleline(row);
                        menu.row(ui, i, || row.clone());
                        ui.end_row();
                    }
                });
                hit = menu.show(ui, 3, RowAct::RULES);
            });
            *texts = out
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::Shape::Text(t) => Some((
                        t.galley.text().to_string(),
                        t.visual_bounding_rect().center(),
                    )),
                    _ => None,
                })
                .collect();
            out.drop_without_applying_deltas();
            hit
        };
        let find = |texts: &[(String, egui::Pos2)], want: &str| {
            let hit = texts.iter().find(|(t, _)| t == want);
            hit.unwrap_or_else(|| panic!("{want}: {texts:?}")).1
        };
        let click = |pos, button| {
            let press = |pressed| egui::Event::PointerButton {
                pos,
                button,
                pressed,
                modifiers: Default::default(),
            };
            [
                vec![egui::Event::PointerMoved(pos)],
                vec![press(true)],
                vec![press(false)],
                vec![],
                vec![],
            ]
        };
        run(vec![], &mut texts);
        run(vec![], &mut texts);
        for events in click(find(&texts, "two"), egui::PointerButton::Secondary) {
            run(events, &mut texts);
        }
        assert!(texts.iter().any(|(t, _)| t == "Move up"), "{texts:?}");
        for events in click(find(&texts, "Remove"), egui::PointerButton::Primary) {
            chosen = run(events, &mut texts).or(chosen);
        }
        assert_eq!(
            chosen,
            Some(Chosen {
                act: RowAct::Remove,
                row: 1
            })
        );
        assert!(
            !texts.iter().any(|(t, _)| t == "Move up"),
            "closed: {texts:?}"
        );
    }
}
