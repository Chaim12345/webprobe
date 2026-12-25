//! The question before a project this computer did not save is opened (Burp's
//! "Trust this project"), and the setting that leaves it out.
//!
//! What a project would switch on by itself is worked out by
//! [`webprobe_core::project_files::trust`]. A project with nothing of the kind, and
//! one this computer saved, opens as before.

use eframe::egui;
use webprobe_core::project::ProjectData;
use webprobe_core::project_files::trust;

use crate::App;
use crate::dialog::WindowExt as _;
use crate::feedback::{self, Level};

/// The user's answer about one file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Open it with all its settings, now and later.
    Trust,
    /// Open it without the settings that act by themselves.
    HoldBack,
}

/// What to ask about `data`, read from `path`; empty when it just opens.
pub fn question(app: &App, path: &str, data: &ProjectData) -> Vec<trust::Risk> {
    if !app.proj.ask_trust || crate::ui_prefs::with(|p| p.suite.trust_projects) {
        return Vec::new();
    }
    let risks = trust::risks(data);
    if risks.is_empty() || trust::is_known(std::path::Path::new(path), &data.project_id) {
        return Vec::new();
    }
    risks
}

/// Called right before `data`, read from `path`, goes into the session.
/// Without an answer (a read that could not ask) an unknown project's settings
/// are held back.
///
/// Holding them back does not make the file known: it still has them until it
/// is saved, and would be opened with them after a crash.
pub fn admit(app: &App, path: &str, data: &mut ProjectData, answer: Option<Answer>) {
    let risks = question(app, path, data);
    if risks.is_empty() {
        return;
    }
    if answer == Some(Answer::Trust) {
        trust::note(std::path::Path::new(path), &data.project_id);
        return;
    }
    trust::hold_back(data);
    app.shared.log(&format!(
        "{path} was not saved by WebProbe on this computer. Switched off or held back:"
    ));
    for risk in &risks {
        app.shared.log(&format!("  {risk}"));
    }
    if data.held_back.is_some() {
        app.shared.log(HELD_WHERE);
    }
    feedback::toast(
        Level::Warn,
        format!(
            "Opened without {} of the project's settings; the event log lists them. They stay in the project, out of force.",
            risks.len()
        ),
    );
}

const HELD_WHERE: &str = "What has no switch of its own is kept in the project: Settings > Suite > Project file puts it in force or deletes it.";

/// The open question, over whichever view is shown. Called every frame.
pub fn window(app: &mut App, ctx: &egui::Context) {
    let Some(opening) = &mut app.proj.opening else {
        return;
    };
    let Some(risks) = opening.asking() else {
        return;
    };
    let at_start = opening.at_start();
    let mut answer = None;
    let mut cancel = false;
    let mut open = true;
    crate::dialog::window("Trust this project?")
        .resizable(false)
        .default_pos(crate::theme::window_pos(ctx))
        .show_dialog(ctx, &mut open, |ui| {
            ui.set_max_width(480.0);
            ui.label("WebProbe on this computer has not saved this project:");
            ui.monospace(&opening.path);
            ui.add_space(4.0);
            ui.label("Opened as it is, it puts these in force:");
            for risk in risks {
                ui.label(format!("\u{2022} {risk}"));
            }
            ui.add_space(4.0);
            ui.label("Trust it only if you know who made it. Without these settings the project opens with its recorded items. They stay in it, out of force, until you switch them on or put them back.");
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Open without them").clicked() {
                    answer = Some(Answer::HoldBack);
                }
                if ui.button("Trust and open").clicked() {
                    answer = Some(Answer::Trust);
                }
                // At start there is no session to go back to.
                if !at_start && ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
    // Escape and the close button do the harmless thing.
    if !open && answer.is_none() {
        cancel = !at_start;
        answer = at_start.then_some(Answer::HoldBack);
    }
    if cancel {
        app.proj.opening = None;
        app.proj.status = "The project was not opened".into();
    } else if answer.is_some() {
        opening.answer = answer;
        ctx.request_repaint();
    }
}

#[cfg(test)]
#[path = "project_trust_tests.rs"]
mod tests;
