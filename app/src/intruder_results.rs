//! What the results window of an attack shows of its rows: the view filter
//! (Burp's "View filter" bar), and the comment and highlight a row is given.

use crate::intruder_run::{CaptureFilter, CompiledCapture, ResultRow, RunState};
use crate::theme;
use eframe::egui::{self, RichText, Ui};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The conditions of the capture filter and of the view filter.
pub fn condition_fields(ui: &mut Ui, f: &mut CaptureFilter, verb: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.label(format!("{verb} by status code:"));
        ui.checkbox(&mut f.status_2xx, "2xx");
        ui.checkbox(&mut f.status_3xx, "3xx");
        ui.checkbox(&mut f.status_4xx, "4xx");
        ui.checkbox(&mut f.status_5xx, "5xx");
    });
    ui.horizontal_wrapped(|ui| {
        ui.label(format!("{verb} by response type:"));
        for (name, on) in types(f) {
            ui.checkbox(on, name);
        }
    });
    ui.horizontal(|ui| {
        ui.label(format!("{verb} by search term:"));
        ui.add(
            egui::TextEdit::singleline(&mut f.search)
                .desired_width(240.0)
                .font(egui::TextStyle::Monospace),
        );
    });
    ui.horizontal(|ui| {
        ui.checkbox(&mut f.regex, "Regex");
        ui.checkbox(&mut f.case_sensitive, "Case sensitive");
        ui.checkbox(&mut f.negative, "Negative search");
    });
    if let Err(e) = f.pattern() {
        ui.label(
            RichText::new(format!("Invalid regex: {e}"))
                .size(12.0)
                .color(theme::bad()),
        )
        .on_hover_text("An invalid term filters nothing; every result is kept.");
    }
}

fn types(f: &mut CaptureFilter) -> [(&'static str, &mut bool); 8] {
    [
        ("HTML", &mut f.mime_html),
        ("Script", &mut f.mime_script),
        ("XML", &mut f.mime_xml),
        ("CSS", &mut f.mime_css),
        ("Other text", &mut f.mime_other_text),
        ("Images", &mut f.mime_images),
        ("Flash", &mut f.mime_flash),
        ("Other binary", &mut f.mime_other_binary),
    ]
}

/// "Show all" and "Hide all".
pub fn show_hide_all(ui: &mut Ui, f: &mut CaptureFilter) {
    ui.horizontal(|ui| {
        if ui.button("Show all").clicked() {
            *f = shows_all();
        }
        if ui.button("Hide all").clicked() {
            for (_, on) in types(f) {
                *on = false;
            }
            (f.status_2xx, f.status_3xx) = (false, false);
            (f.status_4xx, f.status_5xx) = (false, false);
        }
    });
}

fn shows_all() -> CaptureFilter {
    CaptureFilter {
        enabled: true,
        ..Default::default()
    }
}

/// How long a frame may look at results for the filter.
const FRAME: Duration = Duration::from_millis(8);

/// The view filter of a results window: what it hides stays in the results.
pub struct ViewFilter {
    open: bool,
    conditions: CaptureFilter,
    commented: bool,
    highlighted: bool,
    /// The conditions as `verdicts` were made, and the attack they are of.
    made: Option<(CompiledCapture, usize)>,
    /// Whether each row passes, by its place among the rows; rows without one
    /// are still to be looked at.
    verdicts: Vec<bool>,
}

impl Default for ViewFilter {
    fn default() -> Self {
        ViewFilter {
            open: false,
            conditions: shows_all(),
            commented: false,
            highlighted: false,
            made: None,
            verdicts: Vec::new(),
        }
    }
}

impl ViewFilter {
    /// Another attack, with the same conditions.
    pub fn for_next(&self) -> Self {
        ViewFilter {
            conditions: self.conditions.clone(),
            commented: self.commented,
            highlighted: self.highlighted,
            ..Self::default()
        }
    }

    fn reads_messages(&self) -> bool {
        self.conditions != shows_all()
    }

    fn summary(&self) -> String {
        let mut parts = Vec::new();
        let f = &self.conditions;
        let codes = [
            (f.status_2xx, "2xx"),
            (f.status_3xx, "3xx"),
            (f.status_4xx, "4xx"),
            (f.status_5xx, "5xx"),
        ];
        let hidden: Vec<&str> = codes.iter().filter(|c| !c.0).map(|c| c.1).collect();
        if !hidden.is_empty() {
            parts.push(format!("Hiding {}", hidden.join(", ")));
        }
        let mut copy = f.clone();
        let hidden = types(&mut copy).into_iter().filter(|(_, on)| !**on);
        let hidden: Vec<&str> = hidden.map(|(name, _)| name).collect();
        if !hidden.is_empty() {
            parts.push(format!("hiding {}", hidden.join(", ")));
        }
        if !f.search.is_empty() {
            let without = if f.negative { "without" } else { "with" };
            parts.push(format!("results {without} \"{}\"", f.search));
        }
        if f.discard_without_response {
            parts.push("hiding items without responses".into());
        }
        if self.commented {
            parts.push("only commented items".into());
        }
        if self.highlighted {
            parts.push("only highlighted items".into());
        }
        if parts.is_empty() {
            return "Showing all items".into();
        }
        let mut text = parts.join("; ");
        if let Some(first) = text.get_mut(..1) {
            first.make_ascii_uppercase();
        }
        text
    }

    /// The strip above the table, and the conditions when it is open.
    pub fn bar(&mut self, ui: &mut Ui, shown: usize, total: usize) {
        ui.horizontal(|ui| {
            let arrow = if self.open { "\u{25B3}" } else { "\u{25BD}" };
            let text = format!("{arrow}  View filter: {}", self.summary());
            let width = ui.available_width() - 190.0;
            let hover = "Choose which results the table shows; the others are kept";
            if crate::history_filter::filter_strip(ui, width, &text, hover).clicked() {
                self.open = !self.open;
            }
            let count = format!("{shown} shown of {total} results");
            ui.label(RichText::new(count).size(12.0).color(theme::ink_dim()));
        });
        if !self.open {
            return;
        }
        egui::Frame::NONE
            .fill(theme::chrome())
            .inner_margin(8.0)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                condition_fields(ui, &mut self.conditions, "Filter");
                ui.horizontal_wrapped(|ui| {
                    let hide = &mut self.conditions.discard_without_response;
                    ui.checkbox(hide, "Hide items without responses");
                    ui.checkbox(&mut self.commented, "Show only commented items");
                    ui.checkbox(&mut self.highlighted, "Show only highlighted items");
                });
                show_hide_all(ui, &mut self.conditions);
            });
    }

    /// Look at the rows not looked at yet, for as long as a frame has; false
    /// while some are left. `run` tells one attack from another.
    pub fn look(&mut self, run: usize, rows: &[Arc<ResultRow>]) -> bool {
        if !self.reads_messages() {
            self.made = None;
            self.verdicts.clear();
            return true;
        }
        let current = (self.made.as_ref())
            .is_some_and(|(made, of)| *made.filter() == self.conditions && *of == run);
        if !current {
            self.made = Some((CompiledCapture::new(&self.conditions), run));
            self.verdicts.clear();
        }
        let Some((filter, _)) = &self.made else {
            return true;
        };
        let from = Instant::now();
        while let Some(row) = rows.get(self.verdicts.len()) {
            if from.elapsed() > FRAME {
                return false;
            }
            self.verdicts.push(filter.keeps(row));
        }
        true
    }

    /// The rows of `order` that pass, in the same order.
    pub fn of(&self, order: &[usize], rows: &[Arc<ResultRow>]) -> Vec<usize> {
        let passes = |i: &usize| {
            (self.made.is_none() || self.verdicts.get(*i) == Some(&true))
                && rows.get(*i).is_some_and(|r| {
                    (!self.commented || !r.comment.is_empty())
                        && (!self.highlighted || r.highlight.is_some())
                })
        };
        order.iter().copied().filter(passes).collect()
    }
}

/// The comment of the selected row, to read and to write. True when it changed.
pub fn comment_field(ui: &mut Ui, state: &RunState, row: &ResultRow) -> bool {
    let mut text = row.comment.clone();
    let changed = ui
        .horizontal(|ui| {
            let label = format!("Comment on request {}:", row.number);
            ui.label(RichText::new(label).size(12.5).color(theme::ink_dim()));
            let field = egui::TextEdit::singleline(&mut text)
                .id_salt("intruder_comment")
                .desired_width(ui.available_width() - 8.0);
            ui.add(field).changed()
        })
        .inner;
    if changed {
        state.annotate(row.number, |r| r.comment = text);
    }
    changed
}

/// The "Highlight" submenu: the colour picked, `Some(None)` for none.
pub fn highlight_menu(ui: &mut Ui) -> Option<Option<u8>> {
    let mut picked = None;
    ui.menu_button(RichText::new("Highlight").size(13.0), |ui| {
        for (k, name) in theme::HIGHLIGHT_NAMES.iter().enumerate() {
            let fill = theme::highlight_colours(k as u8).0;
            let button = egui::Button::new(RichText::new(*name).size(13.0)).fill(fill);
            if ui.add(button).clicked() {
                picked = Some(Some(k as u8));
                ui.close();
            }
        }
        if ui.button(RichText::new("None").size(13.0)).clicked() {
            picked = Some(None);
            ui.close();
        }
    });
    picked
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(number: usize, status: &str, body: &str) -> Arc<ResultRow> {
        let response = format!("HTTP/1.1 {status} X\r\nContent-Type: text/html\r\n\r\n{body}");
        Arc::new(ResultRow {
            number,
            status: status.into(),
            request: format!("GET /?n={number} HTTP/1.1\r\n\r\n").into_bytes(),
            response: Some(response.into_bytes()),
            ..Default::default()
        })
    }

    fn rows() -> Vec<Arc<ResultRow>> {
        vec![
            row(1, "200", "Welcome"),
            row(2, "302", ""),
            row(3, "200", "Wrong password"),
            Arc::new(ResultRow {
                number: 4,
                comment: "look again".into(),
                highlight: Some(0),
                ..Default::default()
            }),
        ]
    }

    /// The places of the rows `change` leaves, in the order they are asked in.
    fn left(change: impl FnOnce(&mut ViewFilter)) -> Vec<usize> {
        let (mut filter, rows) = (ViewFilter::default(), rows());
        change(&mut filter);
        while !filter.look(1, &rows) {}
        filter.of(&[3, 2, 1, 0], &rows)
    }

    #[test]
    fn a_filter_hides_rows_and_keeps_the_order_of_the_rest() {
        assert_eq!(left(|_| {}), [3, 2, 1, 0]);
        assert_eq!(left(|f| f.conditions.status_3xx = false), [3, 2, 0]);
        assert_eq!(
            left(|f| f.conditions.discard_without_response = true),
            [2, 1, 0]
        );
        let search = |f: &mut ViewFilter, term: &str| {
            f.conditions.search = term.into();
            f.conditions.discard_without_response = true;
        };
        assert_eq!(left(|f| search(f, "wrong")), [2]);
        assert_eq!(
            left(|f| {
                search(f, "wrong");
                f.conditions.negative = true;
            }),
            [1, 0]
        );
        assert_eq!(left(|f| f.commented = true), [3]);
        assert_eq!(left(|f| f.highlighted = true), [3]);
    }

    /// New rows are looked at as they come; other conditions, or another
    /// attack, start over.
    #[test]
    fn the_filter_follows_the_attack() {
        let (mut filter, all) = (ViewFilter::default(), rows());
        filter.conditions.status_3xx = false;
        assert!(filter.look(1, &all[..1]));
        assert_eq!(filter.of(&[0], &all[..1]), [0]);
        assert!(filter.look(1, &all));
        assert_eq!(filter.of(&[0, 1, 2], &all), [0, 2]);
        filter.conditions.status_3xx = true;
        filter.conditions.status_2xx = false;
        assert!(filter.look(1, &all));
        assert_eq!(filter.of(&[0, 1, 2], &all), [1]);
        let other: Vec<_> = all.iter().rev().cloned().collect();
        assert!(filter.look(2, &other));
        assert_eq!(filter.of(&[0, 1, 2], &other), [0, 2]);
    }

    #[test]
    fn the_strip_says_what_is_hidden() {
        let mut f = ViewFilter::default();
        assert_eq!(f.summary(), "Showing all items");
        f.conditions.status_4xx = false;
        f.conditions.mime_images = false;
        f.conditions.search = "token".into();
        f.commented = true;
        assert_eq!(
            f.summary(),
            "Hiding 4xx; hiding Images; results with \"token\"; only commented items"
        );
    }
}
