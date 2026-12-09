//! #991: one file chooser for every file field in the app. Each path field
//! keeps its typed path and gains a "Select file..." button that opens a
//! chooser window (folders first, Up, a name field), the way Burp's
//! dialogs pair a path with a chooser. Read-only file listing; nothing is
//! written here.

use std::path::{Path, PathBuf};

use eframe::egui::{self, RichText, Ui};

use crate::theme;

/// Whether the chooser picks an existing file or names a new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Open,
    Save,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub name: String,
    pub dir: bool,
}

#[derive(Clone, Default)]
struct State {
    open: bool,
    dir: PathBuf,
    name: String,
    entries: Vec<Entry>,
    error: Option<String>,
    hidden: bool,
}

impl State {
    fn enter(&mut self, dir: PathBuf) {
        match listing(&dir, self.hidden) {
            Ok(entries) => {
                self.entries = entries;
                self.error = None;
            }
            Err(e) => {
                self.entries.clear();
                self.error = Some(format!("Cannot list {}: {e}", dir.display()));
            }
        }
        self.dir = dir;
    }
}

/// The entries of `dir`: folders first, then files, each by name without
/// case; names starting with a dot only when `hidden`.
pub(crate) fn listing(dir: &Path, hidden: bool) -> std::io::Result<Vec<Entry>> {
    let mut out: Vec<Entry> = std::fs::read_dir(dir)?
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if !hidden && name.starts_with('.') {
                return None;
            }
            Some(Entry {
                dir: e.path().is_dir(),
                name,
            })
        })
        .collect();
    out.sort_by(|a, b| {
        b.dir
            .cmp(&a.dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(out)
}

/// Where the chooser opens for a typed path: that folder, or the folder of
/// that file with its name filled in, else the working directory.
pub(crate) fn start_at(path: &str) -> (PathBuf, String) {
    let typed = path.trim();
    if !typed.is_empty() {
        let p = Path::new(typed);
        if p.is_dir() {
            return (p.to_path_buf(), String::new());
        }
        if let Some(parent) = p.parent().filter(|d| d.is_dir()) {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            return (parent.to_path_buf(), name);
        }
    }
    (
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        String::new(),
    )
}

/// The path the chooser hands back, or None when it cannot: no name, or
/// (opening) no such file.
pub(crate) fn chosen(dir: &Path, name: &str, mode: Mode) -> Option<PathBuf> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let path = dir.join(name);
    match mode {
        Mode::Open if !path.is_file() => None,
        _ => Some(path),
    }
}

/// A path field: the typed path plus "Select file...". `width` is the whole
/// row's. Returns the text field's response (typed edits); a chosen file
/// replaces `path` and marks the response changed.
pub fn path_field(
    ui: &mut Ui,
    id: &str,
    path: &mut String,
    hint: &str,
    width: f32,
    mode: Mode,
) -> egui::Response {
    let state_id = egui::Id::unique(("file_chooser", id));
    let mut st: State = ui.data_mut(|d| d.get_temp(state_id)).unwrap_or_default();
    let mut resp = ui
        .horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let field = ui.add(
                egui::TextEdit::singleline(path)
                    .hint_text(hint)
                    .desired_width((width - 30.0).max(40.0))
                    .font(egui::TextStyle::Monospace),
            );
            let button = ui
                .add(egui::Button::new(
                    RichText::new(theme::icon::FOLDER_OPEN).size(14.0),
                ))
                .on_hover_text("Select file...");
            if button.clicked() {
                let (dir, name) = start_at(path);
                st.name = name;
                st.open = true;
                st.enter(dir);
            }
            field
        })
        .inner;
    if st.open {
        let mut window_open = true;
        let mut picked: Option<PathBuf> = None;
        let mut cancel = false;
        egui::Window::new(match mode {
            Mode::Open => "Select file",
            Mode::Save => "Save as",
        })
        .id(state_id.with("window"))
        .open(&mut window_open)
        .collapsible(false)
        .default_width(520.0)
        .default_height(420.0)
        .show(ui.ctx(), |ui| {
            ui.horizontal(|ui| {
                if ui.button("Up").clicked()
                    && let Some(parent) = st.dir.parent().map(Path::to_path_buf)
                {
                    st.enter(parent);
                }
                ui.label(
                    RichText::new(st.dir.display().to_string())
                        .monospace()
                        .size(12.0)
                        .color(theme::ink_dim()),
                );
            });
            if ui.checkbox(&mut st.hidden, "Show hidden files").changed() {
                let dir = st.dir.clone();
                st.enter(dir);
            }
            if let Some(e) = &st.error {
                ui.label(RichText::new(e).size(12.0).color(theme::ink_dim()));
            }
            let mut go: Option<PathBuf> = None;
            egui::ScrollArea::vertical()
                .max_height(280.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for e in &st.entries {
                        let label = if e.dir {
                            format!("{} {}/", theme::icon::FOLDER, e.name)
                        } else {
                            format!("{} {}", theme::icon::FILE, e.name)
                        };
                        let r = ui.selectable_label(!e.dir && st.name == e.name, label);
                        if e.dir && r.clicked() {
                            go = Some(st.dir.join(&e.name));
                        } else if !e.dir && r.clicked() {
                            st.name = e.name.clone();
                        }
                        if !e.dir && r.double_clicked() {
                            picked = chosen(&st.dir, &e.name, mode);
                        }
                    }
                });
            if let Some(dir) = go {
                st.enter(dir);
            }
            ui.horizontal(|ui| {
                ui.label("File name:");
                ui.add(egui::TextEdit::singleline(&mut st.name).desired_width(320.0));
            });
            let target = chosen(&st.dir, &st.name, mode);
            ui.horizontal(|ui| {
                let label = match mode {
                    Mode::Open => "Open",
                    Mode::Save => "Save",
                };
                if ui
                    .add_enabled(target.is_some(), egui::Button::new(label))
                    .clicked()
                {
                    picked = target.clone();
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        if let Some(p) = picked {
            *path = p.display().to_string();
            resp.mark_changed();
            st.open = false;
        }
        if cancel || !window_open {
            st.open = false;
        }
    }
    ui.data_mut(|d| d.insert_temp(state_id, st));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_dir() -> PathBuf {
        for n in 0.. {
            let dir = std::env::temp_dir().join(format!("wp-chooser-{}-{n}", std::process::id()));
            if std::fs::create_dir(&dir).is_ok() {
                return dir;
            }
        }
        unreachable!()
    }

    /// #991: folders first, names without case, dot files only on request;
    /// the chooser opens where the typed path points; Open needs a file.
    #[test]
    fn the_chooser_lists_starts_and_picks() {
        let dir = fresh_dir();
        std::fs::create_dir(dir.join("zeta")).unwrap();
        std::fs::write(dir.join("b.txt"), b"").unwrap();
        std::fs::write(dir.join("A.txt"), b"").unwrap();
        std::fs::write(dir.join(".hidden"), b"").unwrap();
        let names = |hidden| {
            listing(&dir, hidden)
                .unwrap()
                .into_iter()
                .map(|e| e.name)
                .collect::<Vec<_>>()
        };
        assert_eq!(names(false), ["zeta", "A.txt", "b.txt"]);
        assert_eq!(names(true), ["zeta", ".hidden", "A.txt", "b.txt"]);

        let typed = dir.join("b.txt").display().to_string();
        assert_eq!(start_at(&typed), (dir.clone(), "b.txt".into()));
        assert_eq!(
            start_at(&dir.display().to_string()),
            (dir.clone(), String::new())
        );
        assert_eq!(start_at("").0, std::env::current_dir().unwrap());

        assert_eq!(chosen(&dir, "b.txt", Mode::Open), Some(dir.join("b.txt")));
        assert_eq!(
            chosen(&dir, "new.txt", Mode::Open),
            None,
            "Open needs a file"
        );
        assert_eq!(
            chosen(&dir, "new.txt", Mode::Save),
            Some(dir.join("new.txt"))
        );
        assert_eq!(chosen(&dir, "  ", Mode::Save), None);
        assert_eq!(
            chosen(&dir, "zeta", Mode::Open),
            None,
            "a folder is not a file"
        );

        for f in ["b.txt", "A.txt", ".hidden"] {
            std::fs::remove_file(dir.join(f)).unwrap();
        }
        std::fs::remove_dir(dir.join("zeta")).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    /// #991: every file field goes through this chooser (the decision's
    /// "one shared helper"). Each listed screen calls `path_field`.
    #[test]
    fn every_file_field_uses_the_chooser() {
        for (name, src) in [
            ("comparer, logger, organizer", include_str!("ui/views.rs")),
            ("project start", include_str!("project_start.rs")),
            ("project save", include_str!("project_io.rs")),
            ("bambdas", include_str!("bambda_ui.rs")),
            ("extensions", include_str!("extensions_ui.rs")),
            ("site map compare", include_str!("sitemap_compare_ui.rs")),
            ("intruder payloads", include_str!("ui/intruder_tab.rs")),
            ("intruder export", include_str!("intruder_ui.rs")),
            ("sequencer", include_str!("sequencer_ui.rs")),
            ("scan library", include_str!("scan_library_ui.rs")),
            ("CA import", include_str!("proxy_settings.rs")),
            ("client certificates", include_str!("tools.rs")),
            ("settings file", include_str!("settings_dialog.rs")),
            ("report", include_str!("report.rs")),
        ] {
            assert!(src.contains("file_chooser::path_field("), "{name}");
        }
    }
}
