//! The list of settings saved under a name (#2111, #2095): use one, save one,
//! delete one. The page that shows it does the using and the saving.

use eframe::egui::{self, RichText, Ui};
use webprobe_core::saved_items::{Kind, Library, SavedError};

use crate::theme;

#[derive(Default)]
pub struct SavedItems {
    /// This user's, unless a test sets another one.
    pub library: Option<Library>,
    /// Read from the disk when the list is first shown and after a change.
    names: Option<Vec<String>>,
    name: String,
    /// Save a fixed value with the action.
    keep_value: bool,
    deleting: Option<String>,
    pub status: String,
}

pub enum Act {
    Use(String),
    Save { name: String, keep_value: bool },
}

impl SavedItems {
    pub fn library(&mut self) -> &Library {
        self.library.get_or_insert_with(Library::user)
    }

    /// Show what came of saving, and read the list again.
    pub fn saved(&mut self, name: &str, left_out: &[String], result: Result<(), SavedError>) {
        self.names = None;
        self.status = match result {
            Ok(()) if left_out.is_empty() => format!("Saved \"{name}\"."),
            Ok(()) => format!("Saved \"{name}\" without {}.", left_out.join(" and ")),
            Err(e) => e.to_string(),
        };
        self.keep_value = false;
    }

    /// `value`: what is to be saved holds a fixed value, so ask about it.
    pub fn show(&mut self, ui: &mut Ui, kind: Kind, value: bool) -> Option<Act> {
        if self.names.is_none() {
            let read = self.library().names(kind);
            self.names = Some(read.unwrap_or_else(|e| {
                self.status = e.to_string();
                Vec::new()
            }));
        }
        let mut act = None;
        ui.horizontal_wrapped(|ui| {
            let names = self.names.as_deref().unwrap_or_default();
            if names.is_empty() {
                ui.label(RichText::new("Nothing saved yet").color(theme::ink_faint()));
            }
            for name in names {
                if ui
                    .button(name.as_str())
                    .on_hover_text("Use it here")
                    .clicked()
                {
                    act = Some(Act::Use(name.clone()));
                }
                let delete = ui.small_button("Delete");
                delete.widget_info(|| {
                    let label = format!("Delete {name}");
                    egui::WidgetInfo::labeled(egui::accesskit::Role::Button, true, label)
                });
                if delete.clicked() {
                    self.deleting = Some(name.clone());
                }
            }
        });
        if let Some(name) = self.deleting.clone() {
            ui.horizontal(|ui| {
                ui.label(format!("Delete \"{name}\" for every project?"));
                if ui.button("Delete it").clicked() {
                    self.status = match self.library().remove(kind, &name) {
                        Ok(()) => format!("Deleted \"{name}\"."),
                        Err(e) => e.to_string(),
                    };
                    (self.names, self.deleting) = (None, None);
                }
                if ui.button("Keep it").clicked() {
                    self.deleting = None;
                }
            });
        }
        ui.horizontal(|ui| {
            let label = ui.label("Save as");
            ui.add(egui::TextEdit::singleline(&mut self.name).desired_width(160.0))
                .labelled_by(label.id);
            if value {
                ui.checkbox(&mut self.keep_value, "with its value")
                    .on_hover_text(
                        "The value may be a secret. Without the tick only its name is saved.",
                    );
            }
            if ui
                .button("Save")
                .on_hover_text("Save it for every project; one with this name is replaced")
                .clicked()
            {
                act = Some(Act::Save {
                    name: self.name.trim().to_string(),
                    keep_value: value && self.keep_value,
                });
            }
        });
        if !self.status.is_empty() {
            ui.label(
                RichText::new(&self.status)
                    .size(12.0)
                    .color(theme::ink_dim()),
            );
        }
        act
    }
}
