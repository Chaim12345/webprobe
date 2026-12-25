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
    /// Which of the lists on the page the user last worked in: a page shows
    /// one under each rule. What follows is that list's alone.
    owner: usize,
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

    /// Another project was opened: what was typed and said is about the old
    /// one. The library itself is the user's and stays.
    pub fn forget(&mut self) {
        self.name.clear();
        self.keep_value = false;
        self.deleting = None;
        self.status.clear();
    }

    /// The list `owner` begins to be worked in: what another list held goes.
    fn work_in(&mut self, owner: usize) {
        if self.owner != owner {
            self.forget();
            self.owner = owner;
        }
    }

    /// `owner`: which list of the page this is, such as the number of its
    /// rule. `value`: what is to be saved holds a fixed value, so ask about
    /// it.
    pub fn show(&mut self, ui: &mut Ui, kind: Kind, owner: usize, value: bool) -> Option<Act> {
        if self.names.is_none() {
            let read = self.library().names(kind);
            self.names = Some(read.unwrap_or_else(|e| {
                self.status = e.to_string();
                Vec::new()
            }));
        }
        let mine = self.owner == owner;
        let (lead, hint) = match kind {
            Kind::Recipe => ("Run", "Run it on the input"),
            Kind::SessionAction => ("Use", "Give this rule the action"),
        };
        let mut act = None;
        let mut delete = None;
        ui.horizontal_wrapped(|ui| {
            let names = self.names.as_deref().unwrap_or_default();
            if names.is_empty() {
                ui.label(RichText::new("Nothing saved yet").color(theme::ink_faint()));
            } else {
                ui.label(lead);
            }
            for name in names {
                // A name and its "Delete" stand close together, apart from
                // the next pair, and wrap as one.
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    if ui.button(name.as_str()).on_hover_text(hint).clicked() {
                        act = Some(Act::Use(name.clone()));
                    }
                    let button = ui.small_button("Delete");
                    button.widget_info(|| {
                        let label = format!("Delete {name}");
                        egui::WidgetInfo::labeled(egui::accesskit::Role::Button, true, label)
                    });
                    if button.clicked() {
                        delete = Some(name.clone());
                    }
                });
                ui.add_space(8.0);
            }
        });
        if let Some(name) = delete {
            self.work_in(owner);
            self.deleting = Some(name);
        }
        ui.horizontal(|ui| {
            let label = ui.label("Save as");
            // Another list's name is not this one's: an empty field, which
            // becomes this list's own with the first letter typed.
            let mut name = if mine {
                std::mem::take(&mut self.name)
            } else {
                String::new()
            };
            let mut keep_value = mine && self.keep_value;
            let field = ui
                .add(egui::TextEdit::singleline(&mut name).desired_width(160.0))
                .labelled_by(label.id);
            let mut ticked = false;
            if value {
                ticked = ui
                    .checkbox(&mut keep_value, "with its value")
                    .on_hover_text(
                        "The value may be a secret. Without the tick only its name is saved.",
                    )
                    .changed();
            }
            let save = ui
                .button("Save")
                .on_hover_text("Save it for every project; one with this name is replaced")
                .clicked();
            if mine || field.changed() || ticked || save {
                self.work_in(owner);
                self.name = name;
                self.keep_value = keep_value;
            }
            if save {
                act = Some(Act::Save {
                    name: self.name.trim().to_string(),
                    keep_value: value && self.keep_value,
                });
            }
        });
        // One line that is always there, for the question before a delete or
        // for what was done. So no button moves under the pointer when the
        // question comes or goes.
        ui.horizontal_wrapped(|ui| {
            ui.set_min_height(ui.spacing().interact_size.y);
            let deleting = self.deleting.clone().filter(|_| self.owner == owner);
            if let Some(name) = deleting {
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
            } else if self.owner == owner && !self.status.is_empty() {
                ui.label(
                    RichText::new(&self.status)
                        .size(12.0)
                        .color(theme::ink_dim()),
                );
            }
        });
        if act.is_some() {
            self.work_in(owner);
        }
        act
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A page has one list under each rule. What was typed or said in one
    /// is not another one's.
    #[test]
    fn each_list_of_a_page_has_its_own_name_and_message() {
        let mut saved = SavedItems::default();
        saved.work_in(0);
        saved.name = "log in".into();
        saved.status = "Saved \"log in\".".into();
        saved.deleting = Some("log in".into());
        saved.work_in(0);
        assert_eq!(saved.name, "log in", "the same list keeps them");
        saved.work_in(1);
        assert_eq!(saved.owner, 1);
        assert_eq!((saved.name.as_str(), saved.status.as_str()), ("", ""));
        assert_eq!(saved.deleting, None);
    }
}
