//! The API tab's windows: the request as code, pasting a curl command or a
//! raw request, and what a new definition changes in a collection.

use eframe::egui::{self, RichText, Ui};
use webprobe_core::api_client::{self as engine, Language, Prepared};
use webprobe_core::net;

use crate::dialog::WindowExt as _;
use crate::file_chooser::{self, SaveChoice};
use crate::{feedback, theme};

use super::ApiView;
use super::tabs::RequestTab;

const DIFF_FILE: &str = "api_diff_file";
/// The largest definition compared.
const DIFF_CAP: usize = 32 << 20;

/// The request as code.
struct CodeWindow {
    /// With secret values written as references.
    masked: Prepared,
    full: Prepared,
    language: Language,
    secrets: bool,
    text: String,
}

impl CodeWindow {
    fn write(&mut self) {
        let from = if self.secrets {
            &self.full
        } else {
            &self.masked
        };
        self.text = engine::generate(self.language, from);
    }
}

struct DiffWindow {
    title: String,
    lines: Vec<String>,
}

#[derive(Default)]
pub struct Dialogs {
    code: Option<CodeWindow>,
    /// The text of the paste window while it is open.
    pub paste: Option<String>,
    /// The collection a definition is being chosen for.
    comparing: Option<String>,
    diff: Option<DiffWindow>,
}

impl Dialogs {
    pub fn open_code(
        &mut self,
        shared: &net::Shared,
        tab: &RequestTab,
        allowed: &std::collections::BTreeSet<String>,
    ) {
        let full = match tab.prepare(allowed) {
            Ok(p) => engine::with_cached_auth(shared, &p),
            Err(e) => {
                feedback::toast(feedback::Level::Error, e.to_string());
                return;
            }
        };
        let masked = match tab.prepare_masked(allowed) {
            Ok(p) => p,
            Err(e) => {
                feedback::toast(feedback::Level::Error, e.to_string());
                return;
            }
        };
        let mut window = CodeWindow {
            masked,
            full,
            language: Language::default(),
            secrets: false,
            text: String::new(),
        };
        window.write();
        self.code = Some(window);
    }

    /// Ask for the definition to compare the collection `id` with.
    pub fn compare(&mut self, ctx: &egui::Context, id: &str) {
        self.comparing = Some(id.to_string());
        file_chooser::open_save(ctx, DIFF_FILE, crate::save_dir::default_dir(), "");
    }

    /// The comparison of the collection `id` with the document `text`.
    pub fn show_diff(&mut self, shared: &net::Shared, id: &str, text: &str) -> Result<(), String> {
        let section = engine::current(shared);
        let old = section
            .collections
            .iter()
            .find(|c| c.id == id)
            .ok_or("the collection is gone")?;
        let new = engine::import_collection(text, engine::detect_format(text))
            .map_err(|e| e.to_string())?;
        let changes = engine::diff_collections(old, &new);
        let lines = changes
            .iter()
            .map(|e| {
                let mut line = format!(
                    "{}: {} {}  ({})",
                    e.change.label(),
                    e.method,
                    e.path,
                    e.name
                );
                if !e.fields.is_empty() {
                    line.push_str(": ");
                    line.push_str(&e.fields.join(", "));
                }
                line
            })
            .collect();
        self.diff = Some(DiffWindow {
            title: format!("Changes to {}", old.name),
            lines,
        });
        Ok(())
    }
}

fn code_window(window: &mut CodeWindow, ui: &mut Ui) {
    let before = (window.language, window.secrets);
    ui.horizontal_wrapped(|ui| {
        for l in Language::ALL {
            ui.selectable_value(&mut window.language, l, l.label());
        }
    });
    ui.checkbox(&mut window.secrets, "Include secret values")
        .on_hover_text("Without them a signature over a secret is not valid");
    if before != (window.language, window.secrets) {
        window.write();
    }
    if ui.button("Copy").clicked() {
        ui.ctx().copy_text(window.text.clone());
    }
    egui::ScrollArea::vertical()
        .max_height(360.0)
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut window.text.as_str())
                    .code_editor()
                    .desired_width(f32::INFINITY),
            );
        });
}

/// Draw whichever of the windows is open.
pub fn show(view: &mut ApiView, shared: &net::Shared, ctx: &egui::Context) {
    if let Some(window) = &mut view.dialogs.code {
        let mut open = true;
        crate::dialog::window("Code snippet")
            .default_width(640.0)
            .default_pos(theme::window_pos(ctx))
            .show_dialog(ctx, &mut open, |ui| code_window(window, ui));
        if !open {
            view.dialogs.code = None;
        }
    }
    if let Some(text) = &mut view.dialogs.paste {
        let mut open = true;
        let mut import = false;
        crate::dialog::window("Paste curl or raw HTTP")
            .default_width(560.0)
            .default_pos(theme::window_pos(ctx))
            .show_dialog(ctx, &mut open, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(300.0)
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(text)
                                .code_editor()
                                .desired_rows(10)
                                .desired_width(f32::INFINITY),
                        );
                    });
                import = ui.button("Import").clicked();
            });
        if import {
            match super::tree::import_text(shared, text) {
                Ok(message) => {
                    feedback::toast(feedback::Level::Success, message);
                    open = false;
                }
                Err(why) => {
                    feedback::toast(feedback::Level::Error, format!("Import failed: {why}"));
                }
            }
        }
        if !open {
            view.dialogs.paste = None;
        }
    }
    if let SaveChoice::Picked(path) = file_chooser::show_open(ctx, DIFF_FILE)
        && let Some(id) = view.dialogs.comparing.take()
    {
        let done = webprobe_core::util::read_text_file_capped(&path, DIFF_CAP)
            .map_err(|e| e.to_string())
            .and_then(|text| view.dialogs.show_diff(shared, &id, &text));
        if let Err(why) = done {
            feedback::toast(feedback::Level::Error, format!("Compare failed: {why}"));
        }
    }
    if let Some(diff) = &view.dialogs.diff {
        let mut open = true;
        crate::dialog::window(diff.title.as_str())
            .id(egui::Id::unique("api_diff_window"))
            .default_width(640.0)
            .default_pos(theme::window_pos(ctx))
            .show_dialog(ctx, &mut open, |ui| {
                if diff.lines.is_empty() {
                    ui.label("No request was added, removed or changed.");
                    return;
                }
                let height = ui.text_style_height(&egui::TextStyle::Body);
                egui::ScrollArea::vertical().max_height(360.0).show_rows(
                    ui,
                    height,
                    diff.lines.len(),
                    |ui, range| {
                        for line in &diff.lines[range] {
                            ui.add(egui::Label::new(RichText::new(line.as_str())).truncate());
                        }
                    },
                );
            });
        if !open {
            view.dialogs.diff = None;
        }
    }
}
