//! The environments editor: the list on the left, the chosen environment's
//! name and variables on the right. An edit is written into the engine's
//! copy at once, the one the agent tools change too.
//!
//! A secret's value is masked here, is left out of exports by
//! [`engine::export_without_secrets`] and is written to the project file only
//! when the environment says so.

use eframe::egui::{self, RichText, Ui};
use webprobe_core::api_client::{self as engine, EnvVariable, Environment, ProjectApiClient};
use webprobe_core::net;

use crate::{confirm, theme};

use super::ApiView;

#[derive(Default)]
pub(super) struct Editor {
    open: bool,
    selected: Option<String>,
    /// The chosen environment as last read, so that a frame clones nothing.
    draft: Option<Environment>,
    /// The revision of the engine's copy `draft` was read at.
    seen: Option<u64>,
}

impl Editor {
    pub(super) fn open(&mut self) {
        self.open = true;
        self.seen = None;
    }

    fn select(&mut self, id: String) {
        self.selected = Some(id);
        self.seen = None;
    }

    /// Read the chosen environment again when the collections have changed.
    /// With none chosen, or the chosen one gone, the active one is shown.
    fn sync(&mut self, shared: &net::Shared) {
        let revision = engine::revision(shared);
        if self.seen == Some(revision) {
            return;
        }
        self.seen = Some(revision);
        let section = engine::current(shared);
        let has = |id: &str| section.environments.iter().any(|e| e.id == id);
        if !self.selected.as_deref().is_some_and(has) {
            self.selected = engine::active_environment(&section)
                .or_else(|| section.environments.first())
                .map(|e| e.id.clone());
        }
        self.draft = self
            .selected
            .as_deref()
            .and_then(|id| section.environments.iter().find(|e| e.id == id))
            .cloned();
    }
}

/// One change to the section that cannot fail.
fn change(shared: &net::Shared, f: impl FnOnce(&mut ProjectApiClient)) {
    let _ = engine::update(shared, |section| {
        f(section);
        Ok::<_, std::convert::Infallible>(())
    });
}

fn add(shared: &net::Shared) -> String {
    let id = engine::new_id();
    let environment = Environment {
        id: id.clone(),
        name: "New environment".into(),
        ..Environment::default()
    };
    change(shared, |section| section.environments.push(environment));
    id
}

/// A copy under the one copied, and its id.
fn duplicate(shared: &net::Shared, id: &str) -> String {
    let new = engine::new_id();
    change(shared, |section| {
        if let Some(at) = section.environments.iter().position(|e| e.id == id) {
            let mut copy = section.environments[at].clone();
            copy.id.clone_from(&new);
            copy.name.push_str(" copy");
            section.environments.insert(at + 1, copy);
        }
    });
    new
}

fn delete(shared: &net::Shared, id: &str) {
    change(shared, |section| {
        section.environments.retain(|e| e.id != id);
        if section.active_environment_id.as_deref() == Some(id) {
            section.active_environment_id = None;
        }
    });
}

/// Write the edited environment back. A name emptied while retyping it is not
/// taken over.
fn store(shared: &net::Shared, draft: &Environment) {
    change(shared, |section| {
        let Some(e) = section.environments.iter_mut().find(|e| e.id == draft.id) else {
            return;
        };
        e.variables.clone_from(&draft.variables);
        e.save_secrets = draft.save_secrets;
        let name = draft.name.trim();
        if !name.is_empty() {
            e.name = name.to_string();
        }
    });
}

fn delete_id() -> egui::Id {
    egui::Id::unique("api_environment_delete")
}

/// The variables as a table. True when something changed.
fn variables(ui: &mut Ui, rows: &mut Vec<EnvVariable>) -> bool {
    let mut changed = false;
    let mut remove = None;
    let width = ((ui.available_width() - 190.0) / 2.0).max(90.0);
    egui::Grid::new("api_environment_variables")
        .num_columns(5)
        .striped(true)
        .show(ui, |ui| {
            for head in ["Enabled", "Name", "Value", "Secret", ""] {
                ui.label(RichText::new(head).size(12.0).color(theme::ink_dim()));
            }
            ui.end_row();
            for (i, v) in rows.iter_mut().enumerate() {
                changed |= ui.checkbox(&mut v.enabled, "").changed();
                changed |= ui
                    .add(egui::TextEdit::singleline(&mut v.name).desired_width(width))
                    .changed();
                changed |= ui
                    .add(
                        egui::TextEdit::singleline(&mut v.value)
                            .password(v.secret)
                            .desired_width(width),
                    )
                    .changed();
                changed |= ui.checkbox(&mut v.secret, "").changed();
                if ui
                    .button("\u{d7}")
                    .on_hover_text("Delete variable")
                    .clicked()
                {
                    remove = Some(i);
                }
                ui.end_row();
            }
        });
    if let Some(i) = remove {
        rows.remove(i);
        changed = true;
    }
    if ui.button("Add variable").clicked() {
        rows.push(EnvVariable {
            enabled: true,
            name: String::new(),
            value: String::new(),
            secret: false,
        });
        changed = true;
    }
    changed
}

fn list(view: &mut ApiView, shared: &net::Shared, ui: &mut Ui) {
    let editor = &mut view.environment_editor;
    ui.horizontal(|ui| {
        if ui.button("Add").clicked() {
            editor.select(add(shared));
        }
        let chosen = editor.draft.is_some();
        if ui
            .add_enabled(chosen, egui::Button::new("Duplicate"))
            .clicked()
            && let Some(id) = editor.selected.clone()
        {
            editor.select(duplicate(shared, &id));
        }
        if ui
            .add_enabled(chosen, egui::Button::new("Delete"))
            .clicked()
        {
            confirm::open(ui.ctx(), delete_id());
        }
    });
    ui.separator();
    let mut pick = None;
    egui::ScrollArea::vertical()
        .id_salt("api_environment_list")
        .max_height(300.0)
        .show(ui, |ui| {
            for (id, name) in &view.environments {
                let on = editor.selected.as_deref() == Some(id.as_str());
                if ui.selectable_label(on, name.as_str()).clicked() {
                    pick = Some(id.clone());
                }
            }
        });
    if let Some(id) = pick {
        editor.select(id);
    }
}

fn detail(editor: &mut Editor, shared: &net::Shared, ui: &mut Ui) {
    let Some(draft) = &mut editor.draft else {
        ui.label(RichText::new("No environments yet.").color(theme::ink_dim()));
        return;
    };
    let id = draft.id.clone();
    let changed = ui
        .push_id(id, |ui| {
            let mut changed = false;
            ui.horizontal(|ui| {
                ui.label("Name");
                changed |= ui
                    .add(egui::TextEdit::singleline(&mut draft.name).desired_width(260.0))
                    .changed();
            });
            egui::ScrollArea::vertical()
                .id_salt("api_environment_rows")
                .max_height(280.0)
                .show(ui, |ui| changed |= variables(ui, &mut draft.variables));
            changed |= ui
                .checkbox(
                    &mut draft.save_secrets,
                    "Save secret values in the project file",
                )
                .changed();
            changed
        })
        .inner;
    if changed {
        store(shared, draft);
        // The draft is what was just written: it is not read again.
        editor.seen = Some(engine::revision(shared));
    }
}

/// Draw the editor's window while it is open.
pub(super) fn show(view: &mut ApiView, shared: &net::Shared, ctx: &egui::Context) {
    if !view.environment_editor.open {
        return;
    }
    view.environment_editor.sync(shared);
    view.sync(shared);
    let mut open = true;
    use crate::dialog::WindowExt as _;
    crate::dialog::window("Environments")
        .resizable(true)
        .default_width(760.0)
        .default_pos(theme::window_pos(ctx))
        .show_dialog(ctx, &mut open, |ui| {
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.set_width(200.0);
                    list(view, shared, ui);
                });
                ui.separator();
                ui.vertical(|ui| {
                    ui.set_width(520.0);
                    // A pick in the list is read before it is drawn.
                    view.environment_editor.sync(shared);
                    detail(&mut view.environment_editor, shared, ui);
                });
            });
        });
    view.environment_editor.open = open;
    let confirmed = confirm::show(ctx, delete_id(), || {
        let draft = view.environment_editor.draft.as_ref();
        let name = draft.map_or("", |e| e.name.as_str());
        confirm::Confirm {
            title: "Delete environment".into(),
            question: format!("Delete the environment {name}?"),
            detail: "Its variables go with it.".into(),
            action: "Delete environment".into(),
        }
    });
    if confirmed && let Some(id) = view.environment_editor.selected.take() {
        delete(shared, &id);
        view.environment_editor.seen = None;
    }
}
