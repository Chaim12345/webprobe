//! The settings a project holds back (#1999): "Open without them" kept them in
//! the project, out of force. Shown in the Project file window and settings.

use crate::App;
use crate::confirm::{self, Confirm};
use crate::feedback::{self, Level};
use egui::Ui;
use webprobe_core::project_files::trust;

/// The settings the project holds back, with the two ways to be done with
/// them; nothing when it holds none.
pub fn controls(app: &mut App, ui: &mut Ui) {
    let Some(held) = &app.proj.held_back else {
        return;
    };
    let risks = trust::held(held);
    ui.add_space(4.0);
    ui.label("Held back since this project was opened without them:");
    for risk in &risks {
        ui.label(format!("\u{2022} {risk}"));
    }
    let delete = egui::Id::unique("held_back_delete");
    let mut put_back = false;
    ui.horizontal(|ui| {
        put_back = ui
            .button("Put them in force")
            .on_hover_text("Settings you have made since stay as they are")
            .clicked();
        if ui.button("Delete them").clicked() {
            confirm::open(ui.ctx(), delete);
        }
    });
    let sure = confirm::show(ui.ctx(), delete, || Confirm {
        detail: "The next save deletes them from the project file. This cannot be undone.".into(),
        ..Confirm::remove(
            "Delete held back settings",
            risks.len(),
            "held back setting",
            "held back settings",
        )
    });
    if put_back {
        put_in_force(app);
    } else if sure {
        app.proj.held_back = None;
    }
}

/// Put what the project holds back in force, as if it had been set by hand.
pub(crate) fn put_in_force(app: &mut App) {
    let Some(held) = app.proj.held_back.clone() else {
        return;
    };
    let risks = trust::held(&held);
    let mut data = crate::project_io::project_tools(app);
    held.put_back(&mut data);
    let done = crate::project_io::reset_keeping_client_keys(app, |app| {
        crate::project_io::apply_project(app, &data, false);
        Ok(())
    });
    if let Err(e) = done {
        feedback::toast(Level::Error, format!("The settings were not put back: {e}"));
        return;
    }
    app.proj.held_back = None;
    app.shared.log("Put in force from the project:");
    for risk in &risks {
        app.shared.log(&format!("  {risk}"));
    }
    feedback::toast(Level::Success, "The held back settings are in force");
}
