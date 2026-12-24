//! What the project file keeps because it could not be read (#1838), in the
//! Project file window: how much there is, its export and its removal.

use crate::App;
use crate::confirm::{self, Confirm};
use crate::feedback::{Level, toast};
use crate::file_chooser::{self, SaveChoice};
use egui::Ui;
use std::path::PathBuf;
use std::sync::Arc;
use webprobe_core::project::kept::{self, Kept};

const CHOOSER: &str = "kept_export";

/// The lines about it; none when nothing is kept.
pub(crate) fn controls(app: &mut App, ui: &mut Ui) {
    let kept = kept::of(&app.shared);
    let Some(what) = kept::summary(&kept) else {
        return;
    };
    crate::tools::hint(
        ui,
        &format!(
            "Kept in this project as it was found, because it could not be read or belongs to an item that could not: {what}."
        ),
    );
    let remove = egui::Id::unique("kept_remove");
    ui.horizontal(|ui| {
        let export = ui
            .button("Export unreadable items\u{2026}")
            .on_hover_text("Write them to a new SQLite file, byte for byte, for diagnosis");
        if export.clicked() {
            let dir = crate::save_dir::default_dir();
            file_chooser::open_save(ui.ctx(), CHOOSER, dir, "unreadable.sqlite");
        }
        if ui.button("Remove unreadable items").clicked() {
            confirm::open(ui.ctx(), remove);
        }
    });
    if let SaveChoice::Picked(path) = file_chooser::show_save(ui.ctx(), CHOOSER) {
        export_to(path, kept.clone());
    }
    let sure = confirm::show(ui.ctx(), remove, || Confirm {
        detail: "The next save deletes them from the project file. This cannot be undone.".into(),
        ..Confirm::remove(
            "Remove unreadable items",
            kept.len(),
            "unreadable item",
            "unreadable items",
        )
    });
    if sure {
        kept::replace(&app.shared, Vec::new());
    }
}

/// Written on a thread of its own: messages can be large.
fn export_to(path: PathBuf, kept: Arc<Vec<Kept>>) {
    let write = move || match kept::export(&path, &kept) {
        Ok(()) => {
            crate::save_dir::remember(&path);
            let text = format!("Unreadable items written to {}", path.display());
            toast(Level::Success, text);
        }
        Err(e) => toast(
            Level::Error,
            format!("The unreadable items were not exported: {e}"),
        ),
    };
    if let Err(e) = webprobe_core::util::try_spawn_named("kept-export", write) {
        toast(Level::Error, format!("No thread to export on: {e}"));
    }
}
