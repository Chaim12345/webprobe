//! #1702: "Save item" asks where to save. The files wait in the context
//! until the "Save as" chooser returns a path; nothing is written before
//! the user picks one.

use std::path::{Path, PathBuf};

use eframe::egui;

use crate::feedback::{Level, toast};

const CHOOSER: &str = "save_items";

/// Files to save: each a default file name and its bytes.
type Files = Vec<(String, Vec<u8>)>;

/// Files waiting for the chooser.
#[derive(Clone, Default)]
struct Pending(Files);

fn pending_id() -> egui::Id {
    egui::Id::unique("save_as_pending")
}

/// Requests made since the last frame. A command handler has no egui
/// context, so it queues here and [`show`] opens the chooser.
static ASKED: std::sync::Mutex<Option<Files>> = std::sync::Mutex::new(None);

/// Ask where to save `files` (default file name, bytes). The chooser opens
/// in the default folder with the first file's name; the others go beside
/// the one chosen, under their own names.
pub fn ask(files: Files) {
    if !files.is_empty() {
        *ASKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(files);
    }
}

/// Held by a test from the command that saves to [`take_asked`]: the queue is
/// the process's.
#[cfg(test)]
pub(crate) static TEST_ASKED: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// What [`ask`] queued, for tests of the commands that save.
#[cfg(test)]
pub(crate) fn take_asked() -> Files {
    ASKED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        .unwrap_or_default()
}

/// Open the chooser for `files`.
fn open(ctx: &egui::Context, files: Files) {
    let Some((first, _)) = files.first() else {
        return;
    };
    crate::file_chooser::open_save(ctx, CHOOSER, crate::save_dir::default_dir(), first);
    ctx.data_mut(|d| d.insert_temp(pending_id(), Pending(files)));
}

/// Open the chooser for a new request, draw it while it is open and write
/// the files when a path is picked. Called every frame.
pub fn show(ctx: &egui::Context) {
    let asked = ASKED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some(files) = asked {
        open(ctx, files);
    }
    match crate::file_chooser::show_save(ctx, CHOOSER) {
        crate::file_chooser::SaveChoice::Pending => {}
        crate::file_chooser::SaveChoice::Cancelled => {
            ctx.data_mut(|d| d.remove::<Pending>(pending_id()));
        }
        crate::file_chooser::SaveChoice::Picked(path) => {
            let files = ctx
                .data_mut(|d| d.remove_temp::<Pending>(pending_id()))
                .unwrap_or_default();
            let (level, message) = write_all(&path, &files.0);
            if level == Level::Success {
                crate::save_dir::remember(&path);
            }
            toast(level, message);
        }
    }
}

/// What "Save item" writes: the request, a blank line and the response.
pub(crate) fn item_bytes(e: &crate::net::HistEntry) -> Vec<u8> {
    let mut bytes = e.req_raw.to_vec();
    bytes.extend_from_slice(b"\r\n\r\n");
    if let Some(r) = &e.resp_raw {
        bytes.extend_from_slice(r);
    }
    bytes
}

/// Where each file goes: the first at `chosen`, the rest in its folder.
fn targets(chosen: &Path, files: &[(String, Vec<u8>)]) -> Vec<PathBuf> {
    let dir = chosen.parent().unwrap_or(Path::new("."));
    files
        .iter()
        .enumerate()
        .map(|(k, (name, _))| {
            if k == 0 {
                chosen.to_path_buf()
            } else {
                dir.join(name)
            }
        })
        .collect()
}

/// Write the files; the message gives the full path (one file) or the
/// folder's full path (several).
pub(crate) fn write_all(chosen: &Path, files: &[(String, Vec<u8>)]) -> (Level, String) {
    let mut saved = 0;
    let mut first_error = None;
    for (path, (_, bytes)) in targets(chosen, files).iter().zip(files) {
        match std::fs::write(path, bytes) {
            Ok(()) => saved += 1,
            Err(e) => {
                first_error.get_or_insert_with(|| format!("{}: {e}", path.display()));
            }
        }
    }
    let dir = chosen.parent().unwrap_or(Path::new("."));
    match (first_error, files.len()) {
        (None, 1) => (Level::Success, format!("Saved to {}", chosen.display())),
        (None, n) => (
            Level::Success,
            format!("Saved {n} items to {}", dir.display()),
        ),
        (Some(e), 1) => (Level::Error, format!("Save failed: {e}")),
        (Some(e), n) => (
            Level::Error,
            format!(
                "Saved {saved} of {n} items to {}; first failure: {e}",
                dir.display()
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_dir() -> PathBuf {
        for n in 0.. {
            let dir = std::env::temp_dir().join(format!("wp-save-as-{}-{n}", std::process::id()));
            if std::fs::create_dir(&dir).is_ok() {
                return dir;
            }
        }
        unreachable!()
    }

    #[test]
    fn the_files_go_where_the_user_chose_and_the_message_gives_the_path() {
        let dir = fresh_dir();
        let files = vec![
            ("item-1.http".to_string(), b"one".to_vec()),
            ("item-2.http".to_string(), b"two".to_vec()),
        ];
        let chosen = dir.join("renamed.http");
        let (level, message) = write_all(&chosen, &files[..1]);
        assert_eq!(level, Level::Success);
        assert_eq!(message, format!("Saved to {}", chosen.display()));
        assert_eq!(std::fs::read(&chosen).unwrap(), b"one");

        let (level, message) = write_all(&chosen, &files);
        assert_eq!(level, Level::Success);
        assert_eq!(message, format!("Saved 2 items to {}", dir.display()));
        assert_eq!(std::fs::read(dir.join("item-2.http")).unwrap(), b"two");

        let missing = dir.join("no-such-folder").join("a.http");
        let (level, message) = write_all(&missing, &files[..1]);
        assert_eq!(level, Level::Error);
        assert!(
            message.contains(&missing.display().to_string()),
            "{message}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Asking writes nothing: the chooser opens in the default folder with
    /// the first name, and cancelling drops the files.
    #[test]
    fn asking_opens_the_chooser_and_writes_nothing() {
        let ctx = egui::Context::default();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            open(ui.ctx(), vec![("item-7.http".into(), b"x".to_vec())]);
            assert_eq!(
                crate::file_chooser::show_save(ui.ctx(), CHOOSER),
                crate::file_chooser::SaveChoice::Pending
            );
        })
        .drop_without_applying_deltas();
        assert!(crate::file_chooser::is_open(&ctx, &[CHOOSER]));
        assert!(ctx.data_mut(|d| d.get_temp::<Pending>(pending_id()).is_some()));
    }
}
