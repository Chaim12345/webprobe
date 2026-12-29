//! Target > Authorization: one identity's session (ledger NX-7), in a dialog:
//! the login it signs in with, the rules that take values from the answers or
//! set parameters, and what a refusal looks like for it.

use eframe::egui::{self, RichText, Ui};
use webprobe_core::authz::{self, Part, Place, Replacement, Source, ValueRule};
use webprobe_core::net::Shared;

use crate::dialog::WindowExt;
use crate::{feedback, theme};

pub(crate) const BUTTON: &str = "Session…";
pub(crate) const KEEP_LABEL: &str = "Keep the login request's credentials in the project";
pub(crate) const ADD_RULE: &str = "Add rule";
pub(crate) const ADD_REPLACEMENT: &str = "Add replacement";
pub(crate) const REMOVE_HINT: &str = "names in the URL, form or JSON body: role, debug";
const REFUSED_HINT: &str = "for this identity, beside the rule of the whole matrix";

/// The session part of an identity as typed.
#[derive(Clone, Default, PartialEq)]
pub struct SignIn {
    pub login: String,
    pub keep_login: bool,
    pub login_env: String,
    pub expired_if: String,
    pub rules: Vec<ValueRule>,
    /// Parameter names, comma separated.
    pub remove_params: String,
    pub refused_if: String,
    pub replace: Vec<Replacement>,
}

/// Which identity's dialog is open, and what is typed beside it.
#[derive(Default)]
pub struct SessionDialog {
    pub editing: Option<usize>,
    item: String,
}

fn note(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(12.0).color(theme::ink_faint()));
}

fn line(ui: &mut Ui, text: &mut String, hint: &'static str, width: f32) -> bool {
    ui.add(
        egui::TextEdit::singleline(text)
            .hint_text(hint)
            .desired_width(width),
    )
    .changed()
}

fn rule_row(ui: &mut Ui, i: usize, rule: &mut ValueRule, remove: &mut Option<usize>) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        changed |= line(ui, &mut rule.name, "Name", 90.0);
        egui::ComboBox::from_id_salt(("authz_rule_from", i))
            .selected_text(rule.from.label())
            .show_ui(ui, |ui| {
                for from in Source::ALL {
                    changed |= ui
                        .selectable_value(&mut rule.from, from, from.label())
                        .changed();
                }
            });
        let hint = if rule.from == Source::Fixed {
            "The value"
        } else {
            "Name, regex or /pointer"
        };
        changed |= line(ui, &mut rule.expr, hint, 190.0);
        ui.label("to");
        egui::ComboBox::from_id_salt(("authz_rule_into", i))
            .selected_text(rule.into.label())
            .show_ui(ui, |ui| {
                for into in Place::ALL {
                    changed |= ui
                        .selectable_value(&mut rule.into, into, into.label())
                        .changed();
                }
            });
        changed |= line(ui, &mut rule.field, "Name (same if empty)", 130.0);
        changed |= line(ui, &mut rule.format, "Bearer {value}", 110.0);
        if ui.button("Remove").clicked() {
            *remove = Some(i);
        }
    });
    changed
}

/// The identity's match and replace rules; true when they changed.
fn replacements(ui: &mut Ui, rules: &mut Vec<Replacement>) -> bool {
    let mut changed = false;
    let mut remove = None;
    for (i, rule) in rules.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt(("authz_replace_part", i))
                .selected_text(rule.part.label())
                .show_ui(ui, |ui| {
                    for part in Part::ALL {
                        changed |= ui
                            .selectable_value(&mut rule.part, part, part.label())
                            .changed();
                    }
                });
            changed |= line(ui, &mut rule.find, "Regular expression", 240.0);
            ui.label("to");
            changed |= line(ui, &mut rule.with, "Text, $1 for a group", 200.0);
            if ui.button("Remove").clicked() {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = remove {
        rules.remove(i);
        changed = true;
    }
    let room = rules.len() < authz::MAX_REPLACEMENTS;
    if ui
        .add_enabled(room, egui::Button::new(ADD_REPLACEMENT))
        .clicked()
    {
        rules.push(Replacement::default());
        changed = true;
    }
    changed
}

/// Draw the dialog of the identity `name`; true when `draft` changed.
pub(crate) fn show(
    dialog: &mut SessionDialog,
    name: &str,
    draft: &mut SignIn,
    error: &str,
    shared: &Shared,
    ctx: &egui::Context,
) -> bool {
    let mut open = true;
    let mut changed = false;
    crate::dialog::window(format!("Session of {name}"))
        .id(egui::Id::unique("authz_session_dialog"))
        .default_width(820.0)
        .show_dialog(ctx, &mut open, |ui| {
            ui.strong("Login request");
            note(
                ui,
                "Sent as this identity before its first replay, and again when its session \
                 has expired. Put a line \"### https\" before each request sent over TLS.",
            );
            egui::ScrollArea::vertical()
                .id_salt("authz_login")
                .max_height(180.0)
                .show(ui, |ui| {
                    changed |= ui
                        .add(
                            egui::TextEdit::multiline(&mut draft.login)
                                .code_editor()
                                .desired_rows(6)
                                .desired_width(f32::INFINITY),
                        )
                        .changed();
                });
            ui.horizontal(|ui| {
                line(ui, &mut dialog.item, "History item #", 110.0);
                if ui.button("Add from history").clicked() {
                    match dialog.item.trim().parse() {
                        Ok(id) => match authz::login_step_from_history(shared, id) {
                            Ok(step) => {
                                draft.login.push_str(&step);
                                changed = true;
                            }
                            Err(e) => feedback::toast(feedback::Level::Warn, e.to_string()),
                        },
                        Err(_) => {
                            feedback::toast(feedback::Level::Warn, "A history item is a number")
                        }
                    }
                }
            });
            changed |= ui.checkbox(&mut draft.keep_login, KEEP_LABEL).changed();
            ui.horizontal(|ui| {
                ui.label("Environment variable with the login");
                changed |= line(ui, &mut draft.login_env, "for headless runs", 200.0);
            });
            ui.horizontal(|ui| {
                ui.label("The session has expired when a response contains");
                changed |= line(ui, &mut draft.expired_if, "empty: status 401", 240.0);
            });
            ui.separator();
            ui.strong("Values put into the replays");
            note(
                ui,
                "Values taken from the answers are held in memory for the run only: never \
                 saved, reported or logged. A fixed value goes into a parameter or placeholder \
                 and is saved in the project, unless the parameter's name says that it is a \
                 secret (token, sid, api_key, password).",
            );
            let mut remove = None;
            for (i, rule) in draft.rules.iter_mut().enumerate() {
                changed |= rule_row(ui, i, rule, &mut remove);
            }
            if let Some(i) = remove {
                draft.rules.remove(i);
                changed = true;
            }
            if ui
                .add_enabled(
                    draft.rules.len() < authz::MAX_RULES,
                    egui::Button::new(ADD_RULE),
                )
                .clicked()
            {
                // A new rule is valid as it stands: a cookie of its own name.
                draft.rules.push(ValueRule {
                    name: (1..)
                        .map(|n| format!("value{n}"))
                        .find(|name| draft.rules.iter().all(|r| r.name != *name))
                        .unwrap_or_default(),
                    into: Place::Parameter,
                    ..ValueRule::default()
                });
                changed = true;
            }
            ui.separator();
            ui.strong("Match and replace");
            note(
                ui,
                "In this identity's replays only, its own cookies and headers included. A header \
                 line replaced by nothing is taken out. The rules are saved in the project, but \
                 not a text that puts in a credential (token=..., Authorization: ...): enter it \
                 again after opening the project.",
            );
            changed |= replacements(ui, &mut draft.replace);
            ui.separator();
            ui.horizontal(|ui| {
                ui.label("Parameters to remove");
                changed |= line(ui, &mut draft.remove_params, REMOVE_HINT, 340.0);
            });
            ui.horizontal(|ui| {
                ui.label("Access is also refused when");
                changed |= line(ui, &mut draft.refused_if, REFUSED_HINT, 480.0);
            });
            if !error.is_empty() {
                ui.label(RichText::new(error).size(12.0).color(theme::bad()));
            }
        });
    if !open {
        dialog.editing = None;
    }
    changed
}
