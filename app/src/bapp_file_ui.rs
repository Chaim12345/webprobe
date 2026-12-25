//! Extensions > Installed: a file dropped on the page opens the Add dialog with
//! it, a `.bapp` is read and asked about before it is installed, and the
//! details show what an installed BApp says of itself (#2100).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::bapp_file::{self, BundleFile, Options, Seen};
use webprobe_core::ext_store::{Installed, Kind};

use crate::sync::Mutex;
use crate::{App, feedback, theme};

/// The bundle that waits for the user's answer, with what there is to know.
#[derive(Clone, Default)]
pub struct Ask(Arc<Mutex<Option<Asked>>>);

/// A bundle and what the user must know of it.
type Asked = (BundleFile, Vec<String>);

impl Ask {
    pub fn clear(&self) {
        *self.0.lock() = None;
    }
}

/// How an install ended.
pub(crate) type Ended = Result<bapp_file::Loaded, webprobe_core::bapp_store::StoreError>;

/// How a file is added: what runs it, and what the dialog's field holds.
fn how_to_add(path: &Path) -> (Kind, String) {
    let text = path.to_string_lossy().into_owned();
    let extension = path.extension().unwrap_or_default().to_ascii_lowercase();
    match extension.to_str() {
        Some("jar" | "bapp" | "py" | "rb") => (Kind::Java, text),
        Some("toml") => (Kind::Wasm, text),
        // A command line: a space in the path must not end the program's name.
        _ if text.contains([' ', '\'', '\\']) && !text.contains('"') => {
            (Kind::Process, format!("\"{text}\""))
        }
        _ => (Kind::Process, text),
    }
}

/// A file dropped while the page is shown fills in the Add dialog, which asks
/// as it does for a file that was typed. Nothing is loaded by the drop itself.
pub(crate) fn take_dropped(app: &mut App, ui: &Ui) {
    let (hovers, dropped) = ui.input(|i| {
        let files = &i.raw.dropped_files;
        (!i.raw.hovered_files.is_empty(), files.clone())
    });
    if hovers {
        let area = ui.max_rect();
        ui.painter()
            .rect_filled(area, 4.0, theme::selection_bg().gamma_multiply(0.85));
        ui.painter().text(
            area.center(),
            egui::Align2::CENTER_CENTER,
            "Drop an extension's file to add it",
            egui::FontId::proportional(16.0),
            theme::ink(),
        );
    }
    let Some(first) = dropped.first() else { return };
    let say = |text: &str| feedback::toast(feedback::Level::Info, text.to_string());
    if app.ext.loading.load(Ordering::SeqCst) {
        return say("An extension is being loaded; drop the file again afterwards");
    }
    let path = first.path();
    if path.is_dir() {
        return say("Drop the extension's file, not its folder");
    }
    if !path.is_file() {
        return say("What was dropped is not a file on this machine");
    }
    if dropped.len() > 1 {
        say("One extension is added at a time: the first file was taken");
    }
    // Another file than the one the dialog was open for.
    app.ext.add_open = false;
    app.ext.open_add_dialog();
    (app.ext.add_kind, app.ext.add_path) = how_to_add(path);
}

/// Next in the Add dialog, for a `.bapp`: read it off this thread, and install
/// it when there is nothing to ask.
pub(crate) fn read(app: &mut App, done: impl FnOnce(Ended) + Send + 'static) {
    let path = app.ext.add_path.trim().to_string();
    let options = options(app, false);
    let ask = app.ext.bapp_ask.clone();
    let shared = Arc::clone(&app.shared);
    app.ext.loading.store(true, Ordering::SeqCst);
    let loading = Arc::clone(&app.ext.loading);
    webprobe_core::util::spawn_contained("bapp_read", move || {
        let file = match BundleFile::read(Path::new(&path)) {
            Ok(file) => file,
            Err(e) => return done(Err(e)),
        };
        let questions = file.questions(&shared);
        if questions.is_empty() {
            bapp_file::install_in_background(&shared, file, options, done);
            return;
        }
        *ask.0.lock() = Some((file, questions));
        loading.store(false, Ordering::SeqCst);
        shared.wake();
    });
}

fn options(app: &App, accepted: bool) -> Options {
    Options {
        routing: app.ext.add_routing.clone(),
        accepted,
    }
}

/// The question about a `.bapp`, in place of the Add dialog's fields: `None`
/// when there is none, false when the user does not want it.
pub(crate) fn question(
    app: &App,
    ui: &mut Ui,
    done: impl FnOnce(Ended) + Send + 'static,
) -> Option<bool> {
    let mut ask = app.ext.bapp_ask.0.lock();
    let (file, questions) = ask.as_ref()?;
    let bapp = &file.bapp;
    let heading = format!("Install {} {}?", bapp.name, bapp.version);
    ui.label(
        RichText::new(heading.replace(" ?", "?"))
            .strong()
            .size(13.0),
    );
    if !bapp.author.is_empty() {
        ui.label(
            RichText::new(format!("By {}, as the file says", bapp.author))
                .size(12.5)
                .color(theme::ink_dim()),
        );
    }
    ui.add_space(6.0);
    for text in questions {
        ui.label(RichText::new(text).size(12.5).color(theme::bad()));
    }
    ui.add_space(6.0);
    ui.label(
        RichText::new("An extension runs with your rights: it can read your files, and send and change requests. Install it only if you know where the file comes from.")
            .size(12.5)
            .color(theme::ink()),
    );
    ui.add_space(8.0);
    let (install, cancel) = ui
        .horizontal(|ui| {
            // Cancel first: the answer that does nothing is the near one.
            let cancel = ui.button("Cancel").clicked();
            (ui.button("Install it all the same").clicked(), cancel)
        })
        .inner;
    if install && let Some((file, _)) = ask.take() {
        app.ext.loading.store(true, Ordering::SeqCst);
        bapp_file::install_in_background(&app.shared, file, options(app, true), done);
    }
    Some(!cancel)
}

/// The rows an installed BApp adds to its details.
pub(crate) fn details(
    shared: &Arc<webprobe_core::net::Shared>,
    item: &Installed,
) -> Vec<(&'static str, String)> {
    if item.kind != Kind::Java {
        return Vec::new();
    }
    let about = match bapp_file::seen(shared, &item.source) {
        Seen::NoBapp => return Vec::new(),
        Seen::Reading => return vec![("BApp", "Reading...".into())],
        Seen::Unreadable(e) => return vec![("BApp", format!("Cannot be read: {e}"))],
        Seen::Known(about) => about,
    };
    let rows = [
        ("BApp", about.name.clone()),
        ("Version", about.version.clone()),
        ("Author", about.author.clone()),
        ("Signature", about.signature_text().to_string()),
    ];
    rows.into_iter().filter(|(_, v)| !v.is_empty()).collect()
}

/// The description of an installed BApp, below its details: it may be long.
pub(crate) fn description(app: &App, ui: &mut Ui, item: &Installed) {
    if item.kind != Kind::Java {
        return;
    }
    let Seen::Known(about) = bapp_file::seen(&app.shared, &item.source) else {
        return;
    };
    if about.description.is_empty() {
        return;
    }
    ui.add_space(8.0);
    ui.label(
        RichText::new("Description")
            .strong()
            .size(12.5)
            .color(theme::ink()),
    );
    let width = ui.clip_rect().right() - ui.cursor().left() - 16.0;
    ui.scope(|ui| {
        ui.set_max_width(width.clamp(200.0, 900.0));
        let text = RichText::new(&about.description)
            .size(12.5)
            .color(theme::ink_dim());
        ui.add(egui::Label::new(text).wrap());
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dropped_file_is_added_as_what_it_is() {
        let how = |path: &str| how_to_add(Path::new(path));
        assert_eq!(how("/x/a.JAR"), (Kind::Java, "/x/a.JAR".into()));
        assert_eq!(how("/x/my ext.bapp"), (Kind::Java, "/x/my ext.bapp".into()));
        assert_eq!(how("/x/extension.toml").0, Kind::Wasm);
        assert_eq!(how("/x/run"), (Kind::Process, "/x/run".into()));
        assert_eq!(how("/x/my run"), (Kind::Process, "\"/x/my run\"".into()));
        let words = webprobe_core::ext_store::split_command(&how("/x/my run").1);
        assert_eq!(words, ["/x/my run"]);
    }

    #[derive(Debug)]
    struct Dropped(std::path::PathBuf);
    impl egui::DroppedFile for Dropped {
        fn path(&self) -> &Path {
            &self.0
        }
        fn bytes(&self) -> Result<Vec<u8>, String> {
            Err("not read by the page".into())
        }
    }

    fn painted(app: &mut App, ctx: &egui::Context, files: &[&Path]) -> String {
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1200.0, 900.0),
            )),
            dropped_files: (files.iter())
                .map(|f| {
                    Arc::new(Dropped(f.to_path_buf())) as Arc<dyn egui::DroppedFile + Send + Sync>
                })
                .collect(),
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                app.ext.sub = 0;
                crate::extensions_ui::extensions(app, ui);
            });
        });
        let mut texts = String::new();
        for shape in &out.shapes {
            if let egui::epaint::Shape::Text(t) = &shape.shape {
                texts.push_str(t.galley.text());
                texts.push('\n');
            }
        }
        out.drop_without_applying_deltas();
        texts
    }

    /// A drop fills in the Add dialog and loads nothing; a bundle that is not
    /// signed is asked about, and Cancel leaves nothing behind.
    #[test]
    fn a_drop_opens_the_add_dialog_and_an_unsigned_bapp_is_asked_about() {
        let dir = std::env::temp_dir().join(format!("wp-drop-{:08x}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("Mine.bapp");
        // An empty zip: it has no signature.
        std::fs::write(&file, [b"PK\x05\x06".as_slice(), &[0; 18]].concat()).unwrap();
        let mut app = App::new(crate::net::Shared::in_memory());
        let ctx = egui::Context::default();
        painted(&mut app, &ctx, &[&dir]);
        assert!(!app.ext.add_open, "a folder is no extension");
        painted(&mut app, &ctx, &[&file]);
        assert!(app.ext.add_open && app.ext.add_kind == Kind::Java);
        assert_eq!(app.ext.add_path, file.to_string_lossy());
        assert!(
            !app.ext.loading.load(Ordering::SeqCst),
            "nothing is loaded yet"
        );

        read(&mut app, |ended| {
            panic!("{:?}", ended.map(|(name, _)| name))
        });
        let began = std::time::Instant::now();
        while app.ext.loading.load(Ordering::SeqCst) {
            assert!(began.elapsed().as_secs() < 30);
            std::thread::yield_now();
        }
        painted(&mut app, &ctx, &[]);
        let texts = painted(&mut app, &ctx, &[]);
        for said in [
            "Install Mine?",
            "It has no signature",
            "Install it all the same",
        ] {
            assert!(texts.contains(said), "{said} in {texts}");
        }
        app.ext.bapp_ask.clear();
        let texts = painted(&mut app, &ctx, &[]);
        assert!(!texts.contains("It has no signature"));
        let listed = webprobe_core::ext_host::with_host(&app.shared, |h| h.extensions.len());
        assert_eq!(listed, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
