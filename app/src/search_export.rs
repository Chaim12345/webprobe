//! "Export" beside the Locator's results: its comments and scripts, whole, to
//! a file or the clipboard.

use crate::App;
use crate::background_job::Job;
use crate::feedback::{Level, toast};
use crate::file_chooser::{self, SaveChoice};
use eframe::egui::{self, Ui};
use std::io::{Error, ErrorKind, Result, Write};
use std::path::PathBuf;
use webprobe_core::search::SearchKind;
use webprobe_core::search::export::{ExportOptions, Written, write_text};

const CHOOSER: &str = "locator_export";

/// The most that is put on the clipboard: other programs have to take it
/// whole.
const CLIPBOARD: usize = 16 << 20;

/// Where an export goes.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
    File(PathBuf),
    Clipboard,
}

/// What an export came to. The text is there when it is for the clipboard.
struct Done {
    to: Target,
    written: Result<(Written, Option<String>)>,
}

/// A search's export: how it is written, and the one under way.
#[derive(Default)]
pub struct ExportView {
    options: ExportOptions,
    job: Job<Done>,
}

/// Text in memory, up to a limit.
struct Limited {
    text: Vec<u8>,
    limit: usize,
}

impl Write for Limited {
    fn write(&mut self, bytes: &[u8]) -> Result<usize> {
        if self.text.len() + bytes.len() > self.limit {
            return Err(Error::new(
                ErrorKind::FileTooLarge,
                format!(
                    "more than {} MB is too much for the clipboard: save it to a file",
                    self.limit >> 20
                ),
            ));
        }
        self.text.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

/// The button, for the kinds that have something to export, and what it
/// started.
pub(crate) fn button(app: &mut App, ui: &mut Ui) {
    if let Some(done) = app.search.export.job.take() {
        finish(ui.ctx(), done);
    }
    let kind = app.search.shown_kind;
    if !matches!(kind, SearchKind::Comments | SearchKind::Scripts) {
        return;
    }
    // A name of its own for each search: the one in front may change while
    // the window is open.
    let chooser = format!("{CHOOSER}_{}", app.search.number);
    if !app.search.results.is_empty() {
        let writing = app.search.export.job.is_running();
        let ready = !app.search.is_running() && !writing;
        let button = ui
            .add_enabled(ready, egui::Button::new("Export\u{2026}").small())
            .on_hover_text("Write every finding whole, to a file or the clipboard")
            .on_disabled_hover_text(match writing {
                true => "The export is being written",
                false => "When the search has ended",
            });
        let mut copy = false;
        egui::Popup::menu(&button)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| {
                let options = &mut app.search.export.options;
                ui.checkbox(&mut options.once, "Remove duplicates")
                    .on_hover_text("Each text once, however many pages have it");
                ui.checkbox(&mut options.addresses, "Include URLs")
                    .on_hover_text("The addresses above each text");
                ui.separator();
                if ui.button("Save to file\u{2026}").clicked() {
                    let name = format!("{}.txt", kind.label().to_lowercase());
                    let dir = crate::save_dir::default_dir();
                    file_chooser::open_save(ui.ctx(), &chooser, dir, &name);
                    ui.close();
                }
                if ui.button("Copy").clicked() {
                    copy = true;
                    ui.close();
                }
            });
        if copy {
            start(app, Target::Clipboard);
        }
    }
    if let SaveChoice::Picked(path) = file_chooser::show_save(ui.ctx(), &chooser) {
        start(app, Target::File(path));
    }
}

/// Write on a worker: a project can have a great deal of script.
fn start(app: &mut App, to: Target) {
    let shared = app.shared.clone();
    let view = &mut *app.search;
    // As the table shows them.
    let hits: Vec<_> = (view.order.iter())
        .filter_map(|at| view.results.get(*at).cloned())
        .collect();
    let mut summary = view.summary;
    if let Some(summary) = &mut summary {
        summary.truncated |= view.is_full();
    }
    let options = view.export.options;
    (view.export.job).start(&app.shared, "locator-export", move || {
        let fill = |out: &mut dyn Write| write_text(&shared, &hits, options, summary.as_ref(), out);
        let written = match &to {
            Target::File(path) => webprobe_core::files::write_private_atomic_with(path, fill)
                .map(|written| (written, None)),
            Target::Clipboard => {
                let mut out = Limited {
                    text: Vec::new(),
                    limit: CLIPBOARD,
                };
                fill(&mut out).map(|written| {
                    let text = String::from_utf8_lossy(&out.text).into_owned();
                    (written, Some(text))
                })
            }
        };
        Done { to, written }
    });
}

fn finish(ctx: &egui::Context, done: Done) {
    let (written, text) = match done.written {
        Ok(result) => result,
        Err(e) => return toast(Level::Error, format!("Nothing was exported: {e}")),
    };
    let place = match &done.to {
        Target::File(path) => {
            crate::save_dir::remember(path);
            format!("written to {}", path.display())
        }
        Target::Clipboard => "copied".to_string(),
    };
    if let Some(text) = text {
        ctx.copy_text(text);
    }
    let what = match written.findings {
        1 => "1 finding".to_string(),
        n => format!("{n} findings"),
    };
    match written.cut {
        0 => toast(Level::Success, format!("{what} {place}")),
        cut => toast(
            Level::Warn,
            format!("{what} {place}. Of {cut} only the beginning: the responses are gone."),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> App {
        let shared = crate::net::Shared::in_memory();
        for (id, path) in [(1, "/a"), (2, "/b")] {
            let long = "x".repeat(3_000);
            let page =
                format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<!-- {long}\nend -->");
            shared.history.push(crate::net::HistEntry {
                id,
                method: "GET".into(),
                host: "app.local".into(),
                port: 80,
                path: path.into(),
                status: "200".into(),
                req_raw: format!("GET {path} HTTP/1.1\r\n\r\n").into_bytes().into(),
                resp_raw: Some(page.into_bytes().into()),
                ..Default::default()
            });
        }
        let mut app = App::new(shared);
        app.search.opts.kind = SearchKind::Comments;
        app.search.start(&app.shared);
        while app.search.is_running() {
            app.search.poll();
            std::thread::yield_now();
        }
        app.search.order = (0..app.search.results.len()).collect();
        app
    }

    fn wait(app: &mut App) -> Done {
        loop {
            if let Some(done) = app.search.export.job.take() {
                return done;
            }
            std::thread::yield_now();
        }
    }

    #[test]
    fn a_file_and_the_clipboard_get_the_same_whole_text() {
        let mut app = app();
        start(&mut app, Target::Clipboard);
        let (written, text) = wait(&mut app).written.unwrap();
        let text = text.unwrap();
        assert_eq!(written.findings, 1);
        assert!(
            text.starts_with("# http://app.local/a\n# http://app.local/b\n<!-- xxx")
                && text.ends_with("x\nend -->\n\n"),
            "{text}"
        );
        let dir = std::env::temp_dir().join(format!("wp-locator-export-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("comments.txt");
        start(&mut app, Target::File(path.clone()));
        wait(&mut app).written.unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The button opens the options, and is only there for what it can export.
    #[test]
    fn the_button_shows_its_options() {
        use crate::ui::tests::{click_text, has_text, painted_frame};
        let mut app = app();
        let ctx = egui::Context::default();
        let draw: fn(&mut App, &mut Ui) = crate::ui::search_view;
        let opened = click_text(
            &ctx,
            &mut app,
            draw,
            "Export\u{2026}",
            egui::PointerButton::Primary,
        );
        for want in [
            "Remove duplicates",
            "Include URLs",
            "Save to file\u{2026}",
            "Copy",
        ] {
            assert!(has_text(&opened, want), "{want}: {opened:?}");
        }
        app.search.shown_kind = SearchKind::Text;
        let texts = painted_frame(&egui::Context::default(), Vec::new(), &mut app, draw);
        assert!(!has_text(&texts, "Export\u{2026}"), "{texts:?}");
    }

    #[test]
    fn too_much_for_the_clipboard_is_refused() {
        let mut out = Limited {
            text: Vec::new(),
            limit: 4,
        };
        out.write_all(b"1234").unwrap();
        assert!(out.write_all(b"5").is_err());
    }
}
