//! A large project in one JSON file is offered to be converted to a database,
//! once (DL-6): every save of a JSON project writes all of it, opening it copies
//! every message, and past 1 GB it cannot be saved at all.
//!
//! The conversion is a save to a new file beside the old one, in the
//! background. The session goes over to it when it is complete; the JSON file
//! stays as it was last saved.

use crate::App;
use crate::dialog::WindowExt as _;
use crate::feedback::{self, Level};
use crate::sync::Mutex;
use eframe::egui;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use webprobe_core::project::{self, ProjectError, recovery_log::Known};
use webprobe_core::project_files;

/// A JSON project this long is offered to be converted: about 40,000 items with
/// a few kilobytes each.
const LARGE: u64 = 256 << 20;

#[derive(Default)]
pub struct ConvertOffer {
    /// The project that was looked at last.
    seen: Option<String>,
    /// The offer that is shown: the project and its size.
    shown: Option<(String, u64)>,
    converting: Option<Converting>,
}

struct Converting {
    from: String,
    to: PathBuf,
    /// The rows of the session that the new file holds.
    known: Known,
    result: Arc<Mutex<Option<Result<(), ProjectError>>>>,
}

/// The size of the project at `path` when it is a JSON file of at least `large`
/// bytes.
fn large_json(path: &Path, large: u64) -> Option<u64> {
    if project::db::is_db_path(path) {
        return None;
    }
    let len = std::fs::metadata(path).ok()?.len();
    (len >= large).then_some(len)
}

/// A name for the database beside the JSON file `path` that nothing has yet.
fn target_beside(path: &Path) -> PathBuf {
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let name = |n: u32| match n {
        1 => format!("{stem}.{}", project::db::EXTENSION),
        n => format!("{stem}-{n}.{}", project::db::EXTENSION),
    };
    (1..)
        .map(|n| path.with_file_name(name(n)))
        .find(|path| path.symlink_metadata().is_err())
        .unwrap_or_else(|| path.with_extension(project::db::EXTENSION))
}

/// Look at the project once when it is another one than before. Not while it is
/// being read.
fn look(app: &mut App, large: u64) {
    let proj = &mut app.proj;
    if proj.opening.is_some()
        || proj.chooser.open
        || proj.load_failed
        || proj.team.is_some()
        || proj.convert.seen.as_deref() == Some(proj.path.as_str())
    {
        return;
    }
    proj.convert.seen = Some(proj.path.clone());
    proj.convert.shown = None;
    if let Some(size) = large_json(Path::new(&proj.path), large)
        && !project_files::was_offered(&proj.path)
        && !project::hold::is_refused(Path::new(&proj.path))
    {
        project_files::note_offered(&proj.path);
        proj.convert.shown = Some((proj.path.clone(), size));
    }
}

/// Write the session to a new database beside the project `from`.
fn convert(app: &mut App, from: String) {
    let to = target_beside(Path::new(&from));
    let known = Known {
        history: app.shared.history.len(),
        crawl: app.shared.crawl.items.len(),
        websockets: app.shared.ws.history.len(),
    };
    let (data, recorded) = crate::project_io::project_parts(app);
    let result = Arc::new(Mutex::new(None));
    let slot = result.clone();
    project::save_made_in_background(
        to.clone(),
        Box::new(move || recorded.put_into(data)),
        Box::new(move |saved| *slot.lock() = Some(saved)),
    );
    app.proj.status = format!("Converting to {}...", to.display());
    app.proj.convert.converting = Some(Converting {
        from,
        to,
        known,
        result,
    });
}

/// Go over to the new file when it is written. Called every frame.
fn finish(app: &mut App) {
    let Some(converting) = &app.proj.convert.converting else {
        return;
    };
    let Some(saved) = converting.result.lock().take() else {
        return;
    };
    let Some(done) = app.proj.convert.converting.take() else {
        return;
    };
    if let Err(e) = saved {
        // Made by this conversion, and without a project in it.
        let _ = webprobe_core::files::remove(&done.to);
        app.proj.status = format!("conversion failed: {e}");
        feedback::toast(
            Level::Error,
            format!(
                "The project was not converted, and goes on in {}: {e}",
                done.from
            ),
        );
        return;
    }
    let to = done.to.display().to_string();
    if app.proj.path != done.from {
        // The session went on to another project meanwhile.
        feedback::toast(Level::Success, format!("Project converted to {to}"));
        return;
    }
    // What was recorded since goes to the log of the new file, and what was
    // changed since into its next save, which is due.
    project::recovery_log::stop(&app.shared);
    app.proj.restored = done.known;
    app.proj.path.clone_from(&to);
    project_files::trust::note(&done.to, &webprobe_core::ext_calls::project_id(&app.shared));
    app.proj.convert.seen = Some(to.clone());
    app.proj.autosave_sig = Default::default();
    if !cfg!(test) {
        project_files::note_used(&to);
    }
    app.proj.status = format!("converted to {to}");
    feedback::toast(
        Level::Success,
        format!(
            "The project is now {to}. {} stays as it was last saved.",
            done.from
        ),
    );
}

/// The offer, and the end of a conversion. Called every frame.
pub fn window(app: &mut App, ctx: &egui::Context) {
    finish(app);
    look(app, LARGE);
    let Some((path, size)) = app.proj.convert.shown.clone() else {
        return;
    };
    let mut open = true;
    let mut answer = None;
    crate::dialog::window("Convert to a database project?")
        .resizable(false)
        .default_pos(crate::theme::window_pos(ctx))
        .show_dialog(ctx, &mut open, |ui| {
            ui.set_max_width(460.0);
            ui.label(format!(
                "{path} is one JSON file of {}. Every save writes all of it, and at 1 GB it can no longer be saved.",
                feedback::byte_size(size as usize)
            ));
            ui.add_space(4.0);
            ui.label("A database project saves only what changed, keeps each message once and compressed, and opens without reading them all. It is written beside this file, which stays as it is.");
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Convert").clicked() {
                    answer = Some(true);
                }
                if ui.button("Not now").clicked() {
                    answer = Some(false);
                }
            });
            ui.label(
                egui::RichText::new("This is asked once for each project. Save as under a name ending in .wpdb does the same later.")
                    .size(12.0)
                    .color(crate::theme::ink_dim()),
            );
        });
    if answer.is_some() || !open {
        app.proj.convert.shown = None;
    }
    if answer == Some(true) {
        convert(app, path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net;

    fn session(dir: &Path) -> App {
        let mut app = App::new(net::Shared::in_memory());
        app.shared.history.extend((1..=3).map(|id| net::HistEntry {
            id,
            req_raw: format!("GET /{id} HTTP/1.1\r\n\r\n").into(),
            ..Default::default()
        }));
        app.proj.path = dir.join("p.json").display().to_string();
        crate::project_io::save_project(&mut app, true).unwrap();
        app
    }

    /// The notices go to one queue for the whole process: leave none for the
    /// tests that look at it.
    fn clear_notices() {
        feedback::drain(&mut feedback::Toasts::new());
    }

    fn fresh(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wp-convert-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_large_json_project_is_offered_once_and_a_database_never() {
        let dir = fresh("offer");
        let mut app = session(&dir);
        let json = app.proj.path.clone();
        look(&mut app, u64::MAX);
        assert!(app.proj.convert.shown.is_none(), "not large");
        app.proj.convert = Default::default();
        look(&mut app, 1);
        assert_eq!(app.proj.convert.shown.as_ref().map(|(p, _)| p), Some(&json));
        // Another start, with the same project.
        app.proj.convert = Default::default();
        look(&mut app, 1);
        assert!(app.proj.convert.shown.is_none(), "asked before");
        let database = dir.join("d.wpdb");
        std::fs::write(&database, "long enough").unwrap();
        assert_eq!(large_json(&database, 1), None);
        let _ = std::fs::remove_dir_all(&dir);
        clear_notices();
    }

    #[test]
    fn a_converted_project_goes_on_in_the_new_file() {
        let dir = fresh("convert");
        let mut app = session(&dir);
        let json = PathBuf::from(&app.proj.path);
        let before = std::fs::read(&json).unwrap();
        // Something has the first name.
        std::fs::write(dir.join("p.wpdb"), "mine").unwrap();
        convert(&mut app, json.display().to_string());
        // Recorded while it is written.
        app.shared.history.push(net::HistEntry {
            id: 4,
            ..Default::default()
        });
        project::wait_for_saves();
        finish(&mut app);
        let to = dir.join("p-2.wpdb");
        assert_eq!(Path::new(&app.proj.path), to);
        assert_eq!(app.proj.restored.history, 3, "the fourth is for the log");
        assert_eq!(project::load(&to).unwrap().history.ids(), [1, 2, 3]);
        assert_eq!(std::fs::read(&json).unwrap(), before, "left as it was");
        assert_eq!(std::fs::read(dir.join("p.wpdb")).unwrap(), b"mine");
        crate::project_io::save_project(&mut app, true).unwrap();
        assert_eq!(project::load(&to).unwrap().history.len(), 4);
        let _ = std::fs::remove_dir_all(&dir);
        clear_notices();
    }
}
