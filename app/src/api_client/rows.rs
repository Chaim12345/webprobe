//! The enabled / name / value / description table of Params, Headers and
//! form bodies, and its bulk edit as text.

use eframe::egui::{self, RichText, Ui};
use webprobe_core::api_client::Param;

use crate::theme;

/// The rows as bulk edit text: `name:value`, `//` before a disabled one.
pub fn to_bulk(rows: &[Param]) -> String {
    rows.iter()
        .map(|p| {
            let off = if p.enabled { "" } else { "//" };
            if p.no_value {
                format!("{off}{}", p.name)
            } else {
                format!("{off}{}:{}", p.name, p.value)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Bulk edit text as rows. A description stays with its name.
pub fn from_bulk(text: &str, old: &[Param]) -> Vec<Param> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let (enabled, line) = match line.strip_prefix("//") {
                Some(rest) => (false, rest),
                None => (true, line),
            };
            let (name, value) = match line.split_once(':') {
                Some((n, v)) => (n.trim(), Some(v.trim_start())),
                None => (line.trim(), None),
            };
            Param {
                name: name.to_string(),
                value: value.unwrap_or_default().to_string(),
                enabled,
                description: old
                    .iter()
                    .find(|p| p.name == name)
                    .map(|p| p.description.clone())
                    .unwrap_or_default(),
                no_value: value.is_none(),
            }
        })
        .collect()
}

/// Draw the table of `what`s. True when the rows changed.
pub fn show(ui: &mut Ui, what: &str, rows: &mut Vec<Param>, bulk: &mut Option<String>) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        if bulk.is_none() && ui.button(format!("Add {what}")).clicked() {
            rows.push(Param::new("", ""));
            changed = true;
        }
        let label = if bulk.is_some() {
            "Key-value edit"
        } else {
            "Bulk edit"
        };
        if ui.button(label).clicked() {
            *bulk = match bulk {
                Some(_) => None,
                None => Some(to_bulk(rows)),
            };
        }
    });
    if let Some(text) = bulk {
        let field = ui.add(
            egui::TextEdit::multiline(text)
                .hint_text("name:value, one per line; // before a line disables it")
                .desired_rows(6)
                .desired_width(f32::INFINITY),
        );
        if field.changed() {
            *rows = from_bulk(text, rows);
            changed = true;
        }
        return changed;
    }
    let mut delete = None;
    let width = ((ui.available_width() - 90.0) / 3.0).max(80.0);
    egui::Grid::new(("api_rows", what))
        .num_columns(5)
        .striped(true)
        .show(ui, |ui| {
            ui.label("");
            for head in ["Name", "Value", "Description"] {
                ui.label(RichText::new(head).size(12.0).color(theme::ink_dim()));
            }
            ui.end_row();
            for (i, p) in rows.iter_mut().enumerate() {
                changed |= ui.checkbox(&mut p.enabled, "").changed();
                changed |= ui
                    .add(egui::TextEdit::singleline(&mut p.name).desired_width(width))
                    .changed();
                if ui
                    .add(egui::TextEdit::singleline(&mut p.value).desired_width(width))
                    .changed()
                {
                    p.no_value = false;
                    changed = true;
                }
                changed |= ui
                    .add(egui::TextEdit::singleline(&mut p.description).desired_width(width))
                    .changed();
                if ui.button("\u{d7}").on_hover_text("Delete").clicked() {
                    delete = Some(i);
                }
                ui.end_row();
            }
        });
    if let Some(i) = delete {
        rows.remove(i);
        changed = true;
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bulk_edit_text_keeps_disabled_rows_and_descriptions() {
        let mut rows = vec![Param::new("a", "1:2"), Param::new("b", "")];
        rows[0].description = "first".into();
        rows[1].enabled = false;
        let text = to_bulk(&rows);
        assert_eq!(text, "a:1:2\n//b:");
        assert_eq!(from_bulk(&text, &rows), rows);
    }
}
