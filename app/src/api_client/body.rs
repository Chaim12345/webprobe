//! The Body sub-tab.

use std::collections::BTreeSet;
use std::mem::discriminant;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::api_client::{Body, Part, PartValue};

use crate::file_chooser::{self, Mode};
use crate::theme;

use super::tabs::RequestTab;

const MODES: [&str; 6] = ["None", "Raw", "Form", "Multipart", "GraphQL", "Binary file"];

const CONTENT_TYPES: [&str; 5] = [
    "text/plain",
    "application/json",
    "application/xml",
    "text/html",
    "application/javascript",
];

fn mode_of(b: &Body) -> usize {
    match b {
        Body::None => 0,
        Body::Raw { .. } => 1,
        Body::Form { .. } => 2,
        Body::Multipart { .. } => 3,
        Body::GraphQl { .. } => 4,
        Body::BinaryFile { .. } => 5,
    }
}

fn empty(mode: usize) -> Body {
    match mode {
        1 => Body::Raw {
            text: String::new(),
            content_type: "application/json".into(),
        },
        2 => Body::Form { pairs: Vec::new() },
        3 => Body::Multipart { parts: Vec::new() },
        4 => Body::GraphQl {
            query: String::new(),
            variables: String::new(),
            operation_name: String::new(),
        },
        5 => Body::BinaryFile {
            path: String::new(),
        },
        _ => Body::None,
    }
}

/// The paths the body names.
fn file_paths(body: &Body) -> Vec<String> {
    match body {
        Body::Multipart { parts } => parts
            .iter()
            .filter_map(|p| match &p.value {
                PartValue::File(path) => Some(path.clone()),
                PartValue::Text(_) => None,
            })
            .collect(),
        Body::BinaryFile { path } => vec![path.clone()],
        _ => Vec::new(),
    }
}

/// A file path field. A path typed or picked here may be read; one that
/// came with a collection needs the user's word first.
fn file_field(
    ui: &mut Ui,
    id: &str,
    path: &mut String,
    resolved: &str,
    allowed: &mut BTreeSet<String>,
) -> bool {
    let changed = file_chooser::path_field(ui, id, path, "File", 420.0, Mode::Open).changed();
    if changed {
        allowed.insert(path.clone());
    } else if !path.is_empty()
        && !allowed.contains(resolved)
        && ui
            .button("Allow reading")
            .on_hover_text("This path came with the collection and has not been read")
            .clicked()
    {
        allowed.insert(resolved.to_string());
    }
    changed
}

fn text_area(ui: &mut Ui, text: &mut String, rows: usize) -> bool {
    ui.add(
        egui::TextEdit::multiline(text)
            .code_editor()
            .desired_rows(rows)
            .desired_width(f32::INFINITY),
    )
    .changed()
}

pub fn show(tab: &mut RequestTab, allowed: &mut BTreeSet<String>, ui: &mut Ui) {
    let current = mode_of(&tab.draft.body);
    let mut pick = current;
    ui.horizontal(|ui| {
        for (mode, label) in MODES.iter().enumerate() {
            if ui.selectable_label(current == mode, *label).clicked() {
                pick = mode;
            }
        }
    });
    let mut changed = false;
    if pick != current {
        let wanted = empty(pick);
        let held = tab
            .body_stash
            .iter()
            .position(|b| discriminant(b) == discriminant(&wanted))
            .map(|i| tab.body_stash.remove(i));
        let old = std::mem::replace(&mut tab.draft.body, held.unwrap_or(wanted));
        tab.body_stash.push(old);
        changed = true;
    }
    // Paths are read as the builder will ask for them, variables resolved.
    let paths = file_paths(&tab.draft.body);
    let resolved: Vec<String> = paths.iter().map(|p| tab.resolved_path(p)).collect();
    let resolve = |path: &str| {
        paths
            .iter()
            .position(|p| p == path)
            .map_or_else(|| path.to_string(), |i| resolved[i].clone())
    };
    match &mut tab.draft.body {
        Body::None => {
            ui.label(RichText::new("No body.").color(theme::ink_dim()));
        }
        Body::Raw { text, content_type } => {
            egui::ComboBox::from_id_salt("api_content_type")
                .selected_text(if content_type.is_empty() {
                    CONTENT_TYPES[0]
                } else {
                    content_type.as_str()
                })
                .width(220.0)
                .show_ui(ui, |ui| {
                    for t in CONTENT_TYPES {
                        if ui.selectable_label(content_type == t, t).clicked() {
                            *content_type = t.to_string();
                            changed = true;
                        }
                    }
                });
            changed |= text_area(ui, text, 8);
        }
        Body::Form { pairs } => {
            changed |= super::rows::show(ui, "field", pairs, &mut None);
        }
        Body::Multipart { parts } => {
            if ui.button("Add part").clicked() {
                parts.push(Part {
                    name: String::new(),
                    value: PartValue::Text(String::new()),
                    content_type: String::new(),
                    enabled: true,
                    description: String::new(),
                });
                changed = true;
            }
            let mut delete = None;
            for (i, part) in parts.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    changed |= ui.checkbox(&mut part.enabled, "").changed();
                    changed |= ui
                        .add(
                            egui::TextEdit::singleline(&mut part.name)
                                .hint_text("Name")
                                .desired_width(140.0),
                        )
                        .changed();
                    let is_file = matches!(part.value, PartValue::File(_));
                    if ui.selectable_label(!is_file, "Text").clicked() && is_file {
                        part.value = PartValue::Text(String::new());
                        changed = true;
                    }
                    if ui.selectable_label(is_file, "File").clicked() && !is_file {
                        part.value = PartValue::File(String::new());
                        changed = true;
                    }
                    match &mut part.value {
                        PartValue::Text(text) => {
                            changed |= ui
                                .add(
                                    egui::TextEdit::singleline(text)
                                        .hint_text("Value")
                                        .desired_width(240.0),
                                )
                                .changed();
                        }
                        PartValue::File(path) => {
                            let resolved = resolve(path.as_str());
                            let id = format!("api_part_{i}");
                            changed |= file_field(ui, &id, path, &resolved, allowed);
                        }
                    }
                    if ui.button("\u{d7}").on_hover_text("Delete").clicked() {
                        delete = Some(i);
                    }
                });
            }
            if let Some(i) = delete {
                parts.remove(i);
                changed = true;
            }
        }
        Body::GraphQl {
            query, variables, ..
        } => {
            ui.label("Query");
            changed |= text_area(ui, query, 6);
            ui.label("Variables");
            changed |= text_area(ui, variables, 3);
        }
        Body::BinaryFile { path } => {
            let resolved = resolve(path.as_str());
            ui.horizontal(|ui| {
                changed |= file_field(ui, "api_binary", path, &resolved, allowed);
            });
        }
    }
    if changed {
        tab.edited();
    }
}
