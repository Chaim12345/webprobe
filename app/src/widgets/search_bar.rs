//! #517: the message editor's search row, Burp's
//! "(?) (gear) (<) (>) [Search...] N highlights", as a widget. It owns no
//! state: the pane lends it the search text, the options and the current
//! match, and hands it the editor's search hotkeys through a closure.

use crate::theme;
use eframe::egui::{self, RichText};

/// A search hotkey of the message editor (Burp's Ctrl+S, Ctrl+, and Ctrl+.).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SearchKey {
    Focus,
    Previous,
    Next,
}

/// The pane's search fields the bar reads and steps.
pub(crate) struct SearchFields<'a> {
    pub(crate) text: &'a mut String,
    pub(crate) case_sensitive: &'a mut bool,
    /// The text is a regular expression.
    pub(crate) regex: &'a mut bool,
    /// The current match, which the arrows step through.
    pub(crate) cur: &'a mut usize,
    /// Scroll the current match into view on the next frame.
    pub(crate) jump: &'a mut bool,
}

pub(crate) struct SearchBar<'a> {
    id: egui::IdSalt,
    fields: SearchFields<'a>,
    highlights: usize,
    editor_focused: bool,
}

impl<'a> SearchBar<'a> {
    pub(crate) fn new(
        id_salt: impl egui::AsIdSalt,
        fields: SearchFields<'a>,
        highlights: usize,
    ) -> Self {
        Self {
            id: egui::IdSalt::new(id_salt),
            fields,
            highlights,
            editor_focused: false,
        }
    }

    /// The pane's editor had the keyboard on the last frame, so the search
    /// hotkeys are this pane's.
    pub(crate) fn editor_focused(mut self, focused: bool) -> Self {
        self.editor_focused = focused;
        self
    }

    /// Draw the row under the pane `pane` (everything above it in the same
    /// column). `take_key` is asked for a pending search hotkey only when
    /// the keyboard is this pane's: its editor or search box has it, or no
    /// widget has it and the pointer is over the pane.
    pub(crate) fn show(
        self,
        ui: &mut egui::Ui,
        pane: egui::Rect,
        take_key: impl FnOnce() -> Option<SearchKey>,
    ) -> egui::Response {
        let SearchBar {
            id,
            fields,
            highlights,
            editor_focused,
        } = self;
        let SearchFields {
            text,
            case_sensitive,
            regex,
            cur,
            jump,
        } = fields;
        let step = |forward: bool, cur: &mut usize, jump: &mut bool| {
            if highlights > 0 {
                *cur = next_match(*cur, highlights, forward);
                *jump = true;
            }
        };
        let row = ui.horizontal(|ui| {
            ui.set_height(28.0);
            ui.add_space(6.0);
            let small = |g: &str| egui::Button::new(RichText::new(g).size(13.0)).min_size(egui::vec2(22.0, 22.0));
            let _ = ui.add(small("?")).on_hover_text(
                "Type to highlight matches in this message. Use the arrows to step through them; the gear sets search options.",
            );
            ui.add_space(2.0);
            egui::menu::MenuButton::new(RichText::new("\u{2699}").size(13.0))
                .config(egui::menu::MenuConfig::new().close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside))
                .ui(ui, |ui| {
                    ui.checkbox(case_sensitive, "Case sensitive");
                    ui.checkbox(regex, "Regex");
                });
            ui.add_space(2.0);
            if ui.add_enabled(highlights > 0, small("\u{2190}")).on_hover_text("Previous match").clicked() {
                step(false, cur, jump);
            }
            ui.add_space(2.0);
            if ui.add_enabled(highlights > 0, small("\u{2192}")).on_hover_text("Next match").clicked() {
                step(true, cur, jump);
            }
            ui.add_space(6.0);
            let w = (ui.available_width() - 110.0).max(80.0);
            let resp = ui.add(
                egui::TextEdit::singleline(text)
                    .id_salt((id, "search"))
                    .hint_text("Search")
                    .desired_width(w),
            );
            resp.widget_info(|| egui::WidgetInfo::labeled(egui::accesskit::Role::SearchInput, true, "Search"));
            // A read-only pane has no text focus: with the keyboard nowhere,
            // the pane under the pointer takes the hotkeys.
            let pointed = ui.memory(|m| m.focused().is_none()) && ui.rect_contains_pointer(pane);
            let here = editor_focused || resp.has_focus() || pointed;
            match here.then(take_key).flatten() {
                Some(SearchKey::Focus) => resp.request_focus(),
                Some(SearchKey::Previous) => step(false, cur, jump),
                Some(SearchKey::Next) => step(true, cur, jump),
                None => {}
            }
            if resp.changed() {
                *cur = 0;
                *jump = true;
            }
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                step(true, cur, jump);
            }
            ui.add_space(8.0);
            let (said, ink) = if *regex && !text.is_empty() && regex::Regex::new(text).is_err() {
                ("Invalid regex".to_string(), theme::bad())
            } else {
                (highlights_label(highlights), theme::ink_dim())
            };
            ui.label(RichText::new(said).size(12.0).color(ink));
        });
        if *cur >= highlights.max(1) {
            *cur = 0;
        }
        let r = row.response.rect;
        ui.painter().rect_filled(
            egui::Rect::from_min_size(
                egui::pos2(r.left(), r.top() - 2.0),
                egui::vec2(r.width(), 1.0),
            ),
            0.0,
            theme::line(),
        );
        row.response
    }
}

/// The match after (or before) `cur` of `highlights`, wrapping round.
fn next_match(cur: usize, highlights: usize, forward: bool) -> usize {
    if highlights == 0 {
        0
    } else if forward {
        (cur + 1) % highlights
    } else if cur == 0 {
        highlights - 1
    } else {
        cur - 1
    }
}

/// "1 highlight", "3 highlights".
fn highlights_label(n: usize) -> String {
    format!("{n} highlight{}", if n == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stepping_wraps_round_both_ways() {
        assert_eq!(next_match(0, 3, true), 1);
        assert_eq!(next_match(2, 3, true), 0);
        assert_eq!(next_match(0, 3, false), 2);
        assert_eq!(next_match(2, 3, false), 1);
        assert_eq!(next_match(0, 0, true), 0, "no matches: stays put");
    }

    #[test]
    fn the_count_reads_as_burp_writes_it() {
        assert_eq!(highlights_label(0), "0 highlights");
        assert_eq!(highlights_label(1), "1 highlight");
        assert_eq!(highlights_label(12), "12 highlights");
    }

    /// Run one frame of the bar with `key` pending.
    fn frame(
        fields: SearchFields<'_>,
        highlights: usize,
        focused: bool,
        key: Option<SearchKey>,
    ) -> bool {
        let ctx = egui::Context::default();
        let mut asked = false;
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(600.0, 100.0),
            )),
            ..Default::default()
        };
        let mut fields = Some(fields);
        ctx.run_ui(raw, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                let pane = ui.max_rect();
                if let Some(fields) = fields.take() {
                    SearchBar::new("bar", fields, highlights)
                        .editor_focused(focused)
                        .show(ui, pane, || {
                            asked = true;
                            key
                        });
                }
            });
        })
        .drop_without_applying_deltas();
        asked
    }

    /// A hotkey reaches the pane whose editor has the keyboard: Next steps
    /// to the following match and asks for it to be scrolled into view.
    #[test]
    fn next_from_the_focused_pane_steps_and_jumps() {
        let (mut text, mut cs, mut re, mut cur, mut jump) =
            ("a".to_string(), false, false, 2, false);
        let fields = SearchFields {
            text: &mut text,
            case_sensitive: &mut cs,
            regex: &mut re,
            cur: &mut cur,
            jump: &mut jump,
        };
        assert!(frame(fields, 3, true, Some(SearchKey::Next)));
        assert_eq!(
            (cur, jump),
            (0, true),
            "wrapped from the last match to the first"
        );
    }

    /// Another pane's hotkey is not taken: with no focus here and the
    /// pointer elsewhere, the closure is never asked.
    #[test]
    fn a_pane_without_the_keyboard_leaves_the_hotkey() {
        let (mut text, mut cs, mut re, mut cur, mut jump) = (String::new(), false, false, 1, false);
        let fields = SearchFields {
            text: &mut text,
            case_sensitive: &mut cs,
            regex: &mut re,
            cur: &mut cur,
            jump: &mut jump,
        };
        assert!(!frame(fields, 3, false, Some(SearchKey::Next)));
        assert_eq!((cur, jump), (1, false));
    }
}
