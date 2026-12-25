//! The message editor's "GraphQL" tab (NX-17): the query laid out, the
//! variables as JSON and the operation name, for a request that carries
//! GraphQL.
//!
//! A message is looked at once; the pane keeps the answer. An edit is
//! written into the message as it was then, one field at a time, so what was
//! not edited (and an edit that was undone) keeps its bytes.

use eframe::egui::{self, RichText, Ui};
use webprobe_core::graphql::format::format_query;
use webprobe_core::graphql::message::{
    Carrier, Edit, GraphqlMessage, batch_copy, batch_remove, detect, detect_batch, rewrite,
};

use crate::theme;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Fields {
    operation_name: String,
    query: String,
    variables: String,
}

/// What the tab shows of one message.
#[derive(Clone, Debug)]
pub(crate) struct View {
    carrier: Carrier,
    /// The operations: one, or those of a batch that were read.
    shown: Vec<Fields>,
    /// How many operations a batch holds; `None` when it is not a batch.
    batch: Option<usize>,
}

impl View {
    /// The view of `message`, when it is a request that carries GraphQL.
    pub(crate) fn of(message: &[u8], pretty_json: fn(&str) -> String) -> Option<View> {
        let fields = |found: GraphqlMessage| Fields {
            operation_name: found.operation_name,
            query: format_query(&found.query),
            variables: pretty_json(&found.variables),
        };
        if let Some(operations) = detect_batch(message) {
            let count = operations.first()?.batch?.1;
            return Some(View {
                carrier: Carrier::Json,
                shown: operations.into_iter().map(fields).collect(),
                batch: Some(count),
            });
        }
        let found = detect(message)?;
        Some(View {
            carrier: found.carrier,
            shown: vec![fields(found)],
            batch: None,
        })
    }

    /// The tab of a message that cannot be edited.
    pub(crate) fn show_read_only(&self, ui: &mut Ui, id: &str) {
        // Which operation of a batch is shown is the pane's, not the
        // message's: it is kept with the pane's other widget state.
        let pick_id = egui::Id::unique((id, "gql-batch-pick"));
        let mut at = ui
            .data(|d| d.get_temp::<usize>(pick_id))
            .unwrap_or(0)
            .min(self.shown.len().saturating_sub(1));
        if self.batch_line(ui, id, &mut at) {
            ui.data_mut(|d| d.insert_temp(pick_id, at));
        }
        let Some(shown) = self.shown.get(at) else {
            return;
        };
        fields(
            ui,
            id,
            self.carrier,
            &mut shown.operation_name.as_str(),
            &mut shown.query.as_str(),
            &mut shown.variables.as_str(),
        );
    }

    /// For a batch: how many operations it holds and which one is shown.
    /// True when another was picked.
    fn batch_line(&self, ui: &mut Ui, id: &str, at: &mut usize) -> bool {
        let Some(count) = self.batch else {
            return false;
        };
        let before = *at;
        ui.horizontal(|ui| {
            ui.label(format!("Batch of {count}: operation"));
            let name = |i: usize| match self.shown.get(i).map(|f| f.operation_name.as_str()) {
                Some(name) if !name.is_empty() => format!("{} ({name})", i + 1),
                _ => (i + 1).to_string(),
            };
            egui::ComboBox::from_id_salt((id, "gql-batch"))
                .selected_text(name(*at))
                .show_ui(ui, |ui| {
                    for i in 0..self.shown.len() {
                        ui.selectable_value(at, i, name(i));
                    }
                });
            if self.shown.len() < count {
                ui.label(
                    RichText::new(format!("the first {} are shown", self.shown.len()))
                        .color(theme::ink_faint()),
                );
            }
        });
        *at != before
    }
}

/// Draw the three fields; true when one of them was edited.
fn fields<'a>(
    ui: &mut Ui,
    id: &str,
    carrier: Carrier,
    operation_name: &'a mut dyn egui::TextBuffer,
    query: &'a mut dyn egui::TextBuffer,
    variables: &'a mut dyn egui::TextBuffer,
) -> bool {
    let mut changed = false;
    ui.label(
        RichText::new(format!("Carried in the {}", carrier.label()))
            .size(11.5)
            .color(theme::ink_faint()),
    );
    ui.horizontal(|ui| {
        ui.label("Operation name");
        let r = ui.add(
            egui::TextEdit::singleline(operation_name)
                .id_salt((id, "gql-name"))
                .desired_width(240.0),
        );
        changed |= named(r, "GraphQL operation name").changed();
    });
    for (label, name, text, rows) in [
        ("Query", "GraphQL query", query, 10),
        ("Variables", "GraphQL variables", variables, 4),
    ] {
        ui.add_space(4.0);
        ui.label(RichText::new(label).strong());
        let r = ui.add(
            egui::TextEdit::multiline(text)
                .id_salt((id, name))
                .code_editor()
                .font(egui::FontId::monospace(theme::mono_size()))
                .desired_rows(rows)
                .desired_width(f32::INFINITY),
        );
        changed |= named(r, name).changed();
    }
    changed
}

fn named(r: egui::Response, name: &'static str) -> egui::Response {
    r.widget_info(|| {
        egui::WidgetInfo::labeled(egui::accesskit::Role::MultilineTextInput, true, name)
    });
    r
}

/// The tab over an editable message.
#[derive(Clone, Debug)]
pub(crate) struct Editor {
    /// The message as it was when it was looked at.
    source: String,
    view: View,
    /// Which operation is edited: 0 unless the message is a batch.
    at: usize,
    now: Fields,
    /// Why the last edit is not in the message.
    error: Option<String>,
    pretty_json: fn(&str) -> String,
}

impl Editor {
    fn new(source: &str, pretty_json: fn(&str) -> String) -> Option<Editor> {
        Editor::at(source, 0, pretty_json)
    }

    /// The editor of `source` on its operation `at`, or its last one.
    fn at(source: &str, at: usize, pretty_json: fn(&str) -> String) -> Option<Editor> {
        let view = View::of(source.as_bytes(), pretty_json)?;
        let at = at.min(view.shown.len().checked_sub(1)?);
        Some(Editor {
            source: source.to_string(),
            now: view.shown[at].clone(),
            view,
            at,
            error: None,
            pretty_json,
        })
    }

    /// Put the edited fields into `text`.
    fn write_back(&mut self, text: &mut String) -> bool {
        let changed = |now: &str, shown: &str| now != shown;
        let (now, shown) = (&self.now, &self.view.shown[self.at]);
        let edit = Edit {
            query: changed(&now.query, &shown.query).then_some(now.query.as_str()),
            variables: changed(&now.variables, &shown.variables).then_some(now.variables.as_str()),
            operation_name: changed(&now.operation_name, &shown.operation_name)
                .then_some(now.operation_name.as_str()),
            at: self.at,
        };
        match rewrite(self.source.as_bytes(), self.view.carrier, edit) {
            Ok(out) => {
                self.error = None;
                // Text spliced into text stays text.
                let out = String::from_utf8_lossy(&out).into_owned();
                let differs = out != *text;
                *text = out;
                differs
            }
            Err(e) => {
                self.error = Some(format!("Not written to the message: {e}"));
                false
            }
        }
    }

    /// Look at `text` again, on operation `at`: after another operation was
    /// picked, or the batch changed. What was edited so far is in `text`.
    fn look_again(&mut self, text: &str, at: usize) {
        match Editor::at(text, at, self.pretty_json) {
            Some(fresh) => *self = fresh,
            None => self.error = Some("The message no longer carries GraphQL.".into()),
        }
    }

    /// Add a copy of the operation shown, or take it out. True when `text`
    /// was changed.
    fn change_batch(&mut self, text: &mut String, add: bool) -> bool {
        let made = if add {
            batch_copy(text.as_bytes(), self.at)
        } else {
            batch_remove(text.as_bytes(), self.at)
        };
        match made {
            Ok(out) => {
                *text = String::from_utf8_lossy(&out).into_owned();
                // The copy is shown; after a removal, the one that follows.
                let at = if add { self.at + 1 } else { self.at };
                self.look_again(text, at);
                true
            }
            Err(e) => {
                self.error = Some(format!("Not changed: {e}"));
                false
            }
        }
    }

    fn show(&mut self, ui: &mut Ui, id: &str, text: &mut String) -> bool {
        let mut at = self.at;
        if self.view.batch_line(ui, id, &mut at) {
            self.look_again(text, at);
        }
        let mut changed = false;
        if self.view.carrier == Carrier::Json {
            ui.horizontal(|ui| {
                let (add, hint) = match self.view.batch {
                    Some(_) => ("Add a copy", "Send this operation once more in the batch"),
                    None => (
                        "Make a batch",
                        "Send this operation twice in one request, as a JSON array",
                    ),
                };
                if ui.button(add).on_hover_text(hint).clicked() {
                    changed |= self.change_batch(text, true);
                }
                let more = self.view.batch.is_some_and(|count| count > 1);
                if self.view.batch.is_some()
                    && ui
                        .add_enabled(more, egui::Button::new("Remove this operation"))
                        .clicked()
                {
                    changed |= self.change_batch(text, false);
                }
            });
        }
        let edited = fields(
            ui,
            id,
            self.view.carrier,
            &mut self.now.operation_name,
            &mut self.now.query,
            &mut self.now.variables,
        );
        if let Some(error) = &self.error {
            ui.colored_label(theme::bad(), error);
        }
        changed | (edited && self.write_back(text))
    }
}

/// Which message a slot was made for.
fn fingerprint(text: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut h);
    h.finish()
}

/// What an editable pane keeps for the tab: the message it last looked at
/// and, when that one carries GraphQL, its editor.
#[derive(Clone, Debug)]
pub(crate) struct Slot {
    made_for: u64,
    editor: Option<Editor>,
}

impl Slot {
    /// Look at `text` unless the slot already did. True when it carries
    /// GraphQL, so the tab is offered. The pane's own JSON layout is passed
    /// in.
    pub(crate) fn update(
        slot: &mut Option<Box<Slot>>,
        text: &str,
        pretty_json: fn(&str) -> String,
    ) -> bool {
        let made_for = fingerprint(text);
        if slot.as_ref().is_none_or(|s| s.made_for != made_for) {
            *slot = Some(Box::new(Slot {
                made_for,
                editor: Editor::new(text, pretty_json),
            }));
        }
        Self::offered(slot.as_deref())
    }

    /// Whether the message looked at last carries GraphQL.
    pub(crate) fn offered(slot: Option<&Slot>) -> bool {
        slot.is_some_and(|s| s.editor.is_some())
    }

    /// Draw the tab; true when `text` was changed.
    pub(crate) fn show(&mut self, ui: &mut Ui, id: &str, text: &mut String) -> bool {
        let Some(editor) = &mut self.editor else {
            return false;
        };
        let changed = editor.show(ui, id, text);
        if changed {
            // Our own edit: not a new message, even where it no longer reads
            // as GraphQL halfway through typing.
            self.made_for = fingerprint(text);
        }
        changed
    }
}

#[cfg(test)]
#[path = "gql_tab_tests.rs"]
mod tests;
