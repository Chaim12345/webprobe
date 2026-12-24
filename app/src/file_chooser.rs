//! #991: one file chooser for every file field in the app. Each path field
//! keeps its typed path and gains a "Select file..." button that opens a
//! chooser window (folders first, Up, a name field), the way Burp's
//! dialogs pair a path with a chooser. Read-only file listing; nothing is
//! written here. The folder is listed off the UI thread and the listing is
//! bounded, so a large folder or a slow mount does not hold the window.

use crate::dialog::WindowExt as _;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use eframe::egui::{self, RichText, Ui};

use crate::theme;

/// Whether the chooser picks an existing file, names a new one, or (a
/// field that both reads and writes) either.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Open,
    Save,
    Any,
}

/// At most this many entries of one folder are shown.
pub(crate) const LIST_MAX: usize = 5_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    /// For display (lossy for a name that is not UTF-8).
    pub name: String,
    /// The name on disk, used to build the path.
    pub os: OsString,
    pub dir: bool,
}

/// One folder's listing: the entries shown, how many more there were, and
/// the entries that could not be read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Listed {
    pub entries: Vec<Entry>,
    pub more: usize,
    pub unreadable: usize,
    pub first_error: Option<String>,
}

type Pending = Arc<Mutex<Option<(PathBuf, std::io::Result<Listed>)>>>;

#[derive(Clone, Default)]
struct State {
    open: bool,
    dir: PathBuf,
    name: String,
    listed: Listed,
    error: Option<String>,
    hidden: bool,
    loading: Option<Pending>,
    /// The existing file the user was asked about replacing.
    replace: Option<PathBuf>,
}

impl State {
    /// List `dir` on a worker; the window shows "Listing..." until done.
    fn enter(&mut self, ctx: &egui::Context, dir: PathBuf) {
        let slot: Pending = Arc::default();
        let (out, ctx, hidden, at) = (slot.clone(), ctx.clone(), self.hidden, dir.clone());
        webprobe_core::util::spawn_contained("file-chooser", move || {
            let r = listing(&at, hidden);
            if let Ok(mut g) = out.lock() {
                *g = Some((at, r));
            }
            ctx.request_repaint();
        });
        self.dir = dir;
        self.listed = Listed::default();
        self.error = None;
        self.loading = Some(slot);
    }

    /// Take a finished listing, if the worker is done.
    fn poll(&mut self) {
        let Some(slot) = &self.loading else { return };
        let done = slot.lock().ok().and_then(|mut g| g.take());
        if let Some((dir, r)) = done {
            self.loading = None;
            match r {
                Ok(listed) => {
                    self.error = listed.first_error.as_ref().map(|e| {
                        format!(
                            "{} entr{} could not be read: {e}",
                            listed.unreadable,
                            if listed.unreadable == 1 { "y" } else { "ies" }
                        )
                    });
                    self.listed = listed;
                }
                Err(e) => {
                    self.listed = Listed::default();
                    self.error = Some(format!("Cannot list {}: {e}", dir.display()));
                }
            }
        }
    }

    /// `path` when nothing is there, or when the user was asked about
    /// replacing it and picks it again. Otherwise the window asks (#1874).
    fn agreed(&mut self, path: PathBuf) -> Option<PathBuf> {
        if !path.exists() || self.replace.as_ref() == Some(&path) {
            return Some(path);
        }
        self.replace = Some(path);
        None
    }

    /// The path for the typed name: a listed entry's on-disk name when the
    /// name is that entry's, else the typed text.
    fn target(&self) -> Option<PathBuf> {
        let name = self.name.trim();
        if name.is_empty() {
            return None;
        }
        Some(match self.listed.entries.iter().find(|e| e.name == name) {
            Some(e) => self.dir.join(&e.os),
            None => self.dir.join(name),
        })
    }
}

/// The entries of `dir`: folders first, then files, each by name without
/// case; names starting with a dot only when `hidden`. At most
/// [`LIST_MAX`] are kept; an entry that cannot be read is counted, with
/// the first error.
pub(crate) fn listing(dir: &Path, hidden: bool) -> std::io::Result<Listed> {
    let mut out = Listed::default();
    for item in std::fs::read_dir(dir)? {
        let e = match item {
            Ok(e) => e,
            Err(err) => {
                out.unreadable += 1;
                out.first_error.get_or_insert_with(|| err.to_string());
                continue;
            }
        };
        let os = e.file_name();
        let name = os.to_string_lossy().into_owned();
        if !hidden && name.starts_with('.') {
            continue;
        }
        // The entry's own type; a link is followed to tell a folder.
        let dir = match e.file_type() {
            Ok(t) if t.is_symlink() => match std::fs::metadata(e.path()) {
                Ok(m) => m.is_dir(),
                Err(err) => {
                    out.unreadable += 1;
                    out.first_error
                        .get_or_insert_with(|| format!("{name}: {err}"));
                    false
                }
            },
            Ok(t) => t.is_dir(),
            Err(err) => {
                out.unreadable += 1;
                out.first_error
                    .get_or_insert_with(|| format!("{name}: {err}"));
                continue;
            }
        };
        out.entries.push(Entry { name, os, dir });
    }
    out.entries.sort_by(|a, b| {
        b.dir
            .cmp(&a.dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    if out.entries.len() > LIST_MAX {
        out.more = out.entries.len() - LIST_MAX;
        out.entries.truncate(LIST_MAX);
    }
    Ok(out)
}

/// Where the chooser opens for a typed path: that folder, or the folder of
/// that file with its name filled in (a bare name is in the working
/// directory, where a relative path is written), else the default folder
/// for saves ([`crate::save_dir::default_dir`]).
pub(crate) fn start_at(path: &str) -> (PathBuf, String) {
    let cwd = || std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let typed = path.trim();
    if !typed.is_empty() {
        let p = Path::new(typed);
        if p.is_dir() {
            return (p.to_path_buf(), String::new());
        }
        let parent = match p.parent() {
            Some(d) if d.as_os_str().is_empty() => Some(cwd()),
            Some(d) if d.is_dir() => Some(d.to_path_buf()),
            _ => None,
        };
        if let Some(parent) = parent {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            return (parent, name);
        }
    }
    (crate::save_dir::default_dir(), String::new())
}

/// The path the chooser hands back, or None when it cannot: (opening) no
/// such file, or a folder. Checked when the user picks, not while drawing.
pub(crate) fn chosen(path: Option<PathBuf>, mode: Mode) -> Option<PathBuf> {
    let path = path?;
    match mode {
        Mode::Open if !path.is_file() => None,
        _ if path.is_dir() => None,
        _ => Some(path),
    }
}

fn state_id(id: &str) -> egui::Id {
    egui::Id::unique(("file_chooser", id))
}

/// Whether the chooser of any of these fields is open. A popup that holds
/// such a field keeps itself open while it is (see [`close_behavior`]).
pub fn is_open(ctx: &egui::Context, ids: &[&str]) -> bool {
    ids.iter().any(|id| {
        ctx.data(|d| d.get_temp::<State>(state_id(id)))
            .is_some_and(|s| s.open)
    })
}

/// The close behaviour for a popup holding the fields `ids`: clicks in
/// an open chooser window are outside the popup, so it ignores clicks
/// while one is open.
pub fn close_behavior(ctx: &egui::Context, ids: &[&str]) -> egui::PopupCloseBehavior {
    if is_open(ctx, ids) {
        egui::PopupCloseBehavior::IgnoreClicks
    } else {
        egui::PopupCloseBehavior::CloseOnClickOutside
    }
}

/// Whether `path` names an existing file, for a read action beside a
/// field that also names new files. Checked once per typed path.
pub fn names_a_file(ui: &Ui, id: &str, path: &str) -> bool {
    let key = state_id(id).with("is_file");
    let path = path.trim();
    if path.is_empty() {
        return false;
    }
    if let Some((p, ok)) = ui.data(|d| d.get_temp::<(String, bool)>(key))
        && p == path
    {
        return ok;
    }
    let ok = Path::new(path).is_file();
    ui.data_mut(|d| d.insert_temp(key, (path.to_string(), ok)));
    ok
}

/// Draw an open chooser's window. Returns the path picked this frame, and
/// whether the window was cancelled or closed. With `ask` a file that is
/// there is handed back only once the user agreed to replace it.
fn window(
    ctx: &egui::Context,
    state_id: egui::Id,
    st: &mut State,
    mode: Mode,
    ask: bool,
) -> (Option<PathBuf>, bool) {
    st.poll();
    let mut window_open = true;
    let mut picked: Option<PathBuf> = None;
    let mut cancel = false;
    crate::dialog::window(match mode {
        Mode::Save => "Save as",
        Mode::Open | Mode::Any => "Select file",
    })
    .id(state_id.with("window"))
    .default_width(520.0)
    .default_height(420.0)
    .show_dialog(ctx, &mut window_open, |ui| {
        ui.horizontal(|ui| {
            if ui.button("Up").clicked()
                && let Some(parent) = st.dir.parent().map(Path::to_path_buf)
            {
                st.enter(ctx, parent);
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
            st.enter(ctx, dir);
        }
        if st.loading.is_some() {
            ui.label(
                RichText::new("Listing...")
                    .size(12.0)
                    .color(theme::ink_dim()),
            );
        }
        if let Some(e) = &st.error {
            ui.label(RichText::new(e).size(12.0).color(theme::ink_dim()));
        }
        if st.listed.more > 0 {
            ui.label(
                RichText::new(format!(
                    "{} more entries not shown; type the name",
                    st.listed.more
                ))
                .size(12.0)
                .color(theme::ink_dim()),
            );
        }
        let mut go: Option<PathBuf> = None;
        let mut pick_name: Option<String> = None;
        let mut pick_now = false;
        egui::ScrollArea::vertical()
            .max_height(280.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for e in &st.listed.entries {
                    let label = if e.dir {
                        format!("{} {}/", theme::icon::FOLDER, e.name)
                    } else {
                        format!("{} {}", theme::icon::FILE, e.name)
                    };
                    let r = ui.selectable_label(!e.dir && st.name == e.name, label);
                    if e.dir && r.clicked() {
                        go = Some(st.dir.join(&e.os));
                    } else if !e.dir && r.clicked() {
                        pick_name = Some(e.name.clone());
                    }
                    if !e.dir && r.double_clicked() {
                        pick_name = Some(e.name.clone());
                        pick_now = true;
                    }
                }
            });
        if let Some(n) = pick_name {
            st.name = n;
        }
        if let Some(dir) = go {
            st.enter(ctx, dir);
        }
        ui.horizontal(|ui| {
            ui.label("File name:");
            ui.add(egui::TextEdit::singleline(&mut st.name).desired_width(320.0));
        });
        let asked = st.replace.is_some() && st.replace == st.target();
        if asked {
            ui.label(
                RichText::new(format!("{} already exists. Replace it?", st.name.trim()))
                    .size(12.5)
                    .color(theme::warn()),
            );
        }
        ui.horizontal(|ui| {
            let label = match mode {
                Mode::Open => "Open",
                Mode::Save if asked => "Replace",
                Mode::Save => "Save",
                Mode::Any => "Select",
            };
            if ui
                .add_enabled(!st.name.trim().is_empty(), egui::Button::new(label))
                .clicked()
            {
                pick_now = true;
            }
            if ui.button("Cancel").clicked() {
                cancel = true;
            }
        });
        if pick_now {
            match chosen(st.target(), mode) {
                Some(path) if ask => picked = st.agreed(path),
                Some(path) => picked = Some(path),
                None => {
                    st.error = Some(match mode {
                        Mode::Open => format!("No such file: {}", st.name.trim()),
                        _ => format!("{} is a folder", st.name.trim()),
                    });
                }
            }
        }
    });
    (picked, cancel || !window_open)
}

/// Open a stand-alone "Save as" chooser (no path field) in `dir` with `name`
/// filled in. Draw it with [`show_save`] every frame.
pub fn open_save(ctx: &egui::Context, id: &str, dir: PathBuf, name: &str) {
    let state_id = state_id(id);
    let mut st: State = ctx.data_mut(|d| d.get_temp(state_id)).unwrap_or_default();
    st.name = name.to_string();
    st.replace = None;
    st.open = true;
    st.enter(ctx, dir);
    ctx.data_mut(|d| d.insert_temp(state_id, st));
}

/// What a stand-alone chooser did this frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SaveChoice {
    /// Not open, or open and still undecided.
    Pending,
    Picked(PathBuf),
    Cancelled,
}

/// Draw the chooser [`open_save`] opened, if it is open. The caller writes
/// the path it hands back: the window has asked about a file that is there.
pub fn show_save(ctx: &egui::Context, id: &str) -> SaveChoice {
    show_alone(ctx, id, Mode::Save)
}

/// [`show_save`] for a chooser that asks for an existing file: open it with
/// [`open_save`] (an empty `name`), draw it with this every frame.
pub fn show_open(ctx: &egui::Context, id: &str) -> SaveChoice {
    show_alone(ctx, id, Mode::Open)
}

fn show_alone(ctx: &egui::Context, id: &str, mode: Mode) -> SaveChoice {
    let state_id = state_id(id);
    let Some(mut st) = ctx.data_mut(|d| d.get_temp::<State>(state_id)) else {
        return SaveChoice::Pending;
    };
    if !st.open {
        return SaveChoice::Pending;
    }
    let (picked, closed) = window(ctx, state_id, &mut st, mode, mode == Mode::Save);
    let out = match picked {
        Some(p) => SaveChoice::Picked(p),
        None if closed => SaveChoice::Cancelled,
        None => SaveChoice::Pending,
    };
    if out != SaveChoice::Pending {
        st.open = false;
        st.loading = None;
    }
    ctx.data_mut(|d| d.insert_temp(state_id, st));
    out
}

/// A path field: the typed path plus "Select file...". `width` is the whole
/// row's. Returns the text field's response (typed edits); a chosen file
/// replaces `path` and marks the response changed. A disabled field closes
/// its chooser.
pub fn path_field(
    ui: &mut Ui,
    id: &str,
    path: &mut String,
    hint: &str,
    width: f32,
    mode: Mode,
) -> egui::Response {
    let state_id = state_id(id);
    let mut st: State = ui.data_mut(|d| d.get_temp(state_id)).unwrap_or_default();
    if !ui.is_enabled() {
        st.open = false;
    }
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
                st.enter(ui.ctx(), dir);
            }
            field
        })
        .inner;
    if st.open {
        // Nothing is written yet: the button that writes to the field's path
        // asks (`export_guard`).
        let (picked, closed) = window(ui.ctx(), state_id, &mut st, mode, false);
        if let Some(p) = picked {
            *path = p.display().to_string();
            resp.mark_changed();
            st.open = false;
        }
        if closed {
            st.open = false;
        }
    }
    if !st.open {
        st.loading = None;
    }
    ui.data_mut(|d| d.insert_temp(state_id, st));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1698: Escape cancels the chooser.
    #[test]
    fn escape_cancels_the_chooser() {
        let ctx = egui::Context::default();
        let id = "chooser_escape_test";
        open_save(&ctx, id, std::env::temp_dir(), "out.txt");
        let mut last = SaveChoice::Pending;
        crate::dialog::testing::frames_then_escape(&ctx, |ui| {
            if last == SaveChoice::Pending {
                last = show_save(ui.ctx(), id);
            }
        });
        assert_eq!(last, SaveChoice::Cancelled);
    }

    fn fresh_dir() -> PathBuf {
        for n in 0.. {
            let dir = std::env::temp_dir().join(format!("wp-chooser-{}-{n}", std::process::id()));
            if std::fs::create_dir(&dir).is_ok() {
                return dir;
            }
        }
        unreachable!()
    }

    /// #1874: a file that is there is handed back at the second try, a name
    /// that is free at the first, and each file is asked about by itself.
    #[test]
    fn an_existing_file_is_asked_about_before_it_is_replaced() {
        let dir = fresh_dir();
        let (one, two) = (dir.join("one.txt"), dir.join("two.txt"));
        std::fs::write(&one, b"1").unwrap();
        std::fs::write(&two, b"2").unwrap();
        let mut st = State::default();
        let free = dir.join("free.txt");
        assert_eq!(st.agreed(free.clone()), Some(free));
        assert_eq!(st.agreed(one.clone()), None);
        assert_eq!(st.agreed(two.clone()), None);
        assert_eq!(st.agreed(one.clone()), None);
        assert_eq!(st.agreed(one.clone()), Some(one));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #991: folders first, names without case, dot files only on request;
    /// the chooser opens where the typed path points (a bare name keeps its
    /// name); Open needs a file, Save and Any take a new name.
    #[test]
    fn the_chooser_lists_starts_and_picks() {
        let dir = fresh_dir();
        std::fs::create_dir(dir.join("zeta")).unwrap();
        std::fs::write(dir.join("b.txt"), b"").unwrap();
        std::fs::write(dir.join("A.txt"), b"").unwrap();
        std::fs::write(dir.join(".hidden"), b"").unwrap();
        let names = |hidden| {
            let l = listing(&dir, hidden).unwrap();
            assert_eq!((l.more, l.unreadable), (0, 0));
            l.entries.into_iter().map(|e| e.name).collect::<Vec<_>>()
        };
        assert_eq!(names(false), ["zeta", "A.txt", "b.txt"]);
        assert_eq!(names(true), ["zeta", ".hidden", "A.txt", "b.txt"]);

        let typed = dir.join("b.txt").display().to_string();
        assert_eq!(start_at(&typed), (dir.clone(), "b.txt".into()));
        assert_eq!(
            start_at(&dir.display().to_string()),
            (dir.clone(), String::new())
        );
        assert_eq!(start_at("").0, crate::save_dir::default_dir());
        // #991 review: a bare name keeps its name, in the working directory.
        assert_eq!(
            start_at("new-project.json"),
            (std::env::current_dir().unwrap(), "new-project.json".into())
        );

        let at = |n: &str| Some(dir.join(n));
        assert_eq!(chosen(at("b.txt"), Mode::Open), Some(dir.join("b.txt")));
        assert_eq!(chosen(at("new.txt"), Mode::Open), None, "Open needs a file");
        assert_eq!(chosen(at("new.txt"), Mode::Save), Some(dir.join("new.txt")));
        assert_eq!(chosen(at("new.txt"), Mode::Any), Some(dir.join("new.txt")));
        assert_eq!(chosen(at("b.txt"), Mode::Any), Some(dir.join("b.txt")));
        assert_eq!(chosen(None, Mode::Save), None);
        assert_eq!(
            chosen(at("zeta"), Mode::Open),
            None,
            "a folder is not a file"
        );
        assert_eq!(chosen(at("zeta"), Mode::Save), None);

        let st = State {
            dir: dir.clone(),
            name: " b.txt ".into(),
            listed: listing(&dir, false).unwrap(),
            ..Default::default()
        };
        assert_eq!(st.target(), Some(dir.join("b.txt")));

        for f in ["b.txt", "A.txt", ".hidden"] {
            std::fs::remove_file(dir.join(f)).unwrap();
        }
        std::fs::remove_dir(dir.join("zeta")).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    /// #991 review: a name that is not UTF-8 is picked by its bytes on
    /// disk, not by its lossy display text.
    #[cfg(unix)]
    #[test]
    fn a_non_utf8_name_is_picked_by_its_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let dir = fresh_dir();
        let raw = std::ffi::OsStr::from_bytes(b"caf\xe9.txt");
        if std::fs::write(dir.join(raw), b"").is_err() {
            // A filesystem that refuses such names has nothing to test.
            std::fs::remove_dir(&dir).unwrap();
            return;
        }
        let listed = listing(&dir, false).unwrap();
        let e = &listed.entries[0];
        assert_eq!(e.os, raw);
        let st = State {
            dir: dir.clone(),
            name: e.name.clone(),
            listed: listed.clone(),
            ..Default::default()
        };
        let path = chosen(st.target(), Mode::Open).expect("the listed file");
        assert_eq!(path, dir.join(raw));
        std::fs::remove_file(dir.join(raw)).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    /// #991 review: a large folder is cut to the bound and says how many
    /// more it had.
    #[test]
    fn a_large_folder_is_bounded() {
        let dir = fresh_dir();
        for i in 0..LIST_MAX + 3 {
            std::fs::write(dir.join(format!("f{i:05}")), b"").unwrap();
        }
        let l = listing(&dir, false).unwrap();
        assert_eq!((l.entries.len(), l.more), (LIST_MAX, 3));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #991 review: a disabled field closes its chooser, and a popup that
    /// holds an open chooser ignores clicks.
    #[test]
    fn a_disabled_field_closes_its_chooser() {
        let ctx = egui::Context::default();
        let id = "chooser_test_field";
        ctx.data_mut(|d| {
            d.insert_temp(
                state_id(id),
                State {
                    open: true,
                    ..Default::default()
                },
            )
        });
        assert!(is_open(&ctx, &[id]));
        assert_eq!(
            close_behavior(&ctx, &[id]),
            egui::PopupCloseBehavior::IgnoreClicks
        );
        let mut path = String::new();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.add_enabled_ui(false, |ui| {
                path_field(ui, id, &mut path, "", 200.0, Mode::Open);
            });
        })
        .drop_without_applying_deltas();
        assert!(!is_open(&ctx, &[id]));
        assert_eq!(
            close_behavior(&ctx, &[id]),
            egui::PopupCloseBehavior::CloseOnClickOutside
        );
    }

    /// #991: every file field goes through this chooser (the decision's
    /// "one shared helper"). Each field is named by its chooser id, so a
    /// field put back to a plain text box fails here even when another
    /// field of the same screen still uses the chooser.
    #[test]
    fn every_file_field_uses_the_chooser() {
        let squash = |s: &str| s.split_whitespace().collect::<String>();
        for (src, ids) in [
            (
                include_str!("ui/views.rs"),
                &[
                    "comparer_load",
                    "comparer_export",
                    "logger_export",
                    "organizer_export",
                    "organizer_item_export",
                ][..],
            ),
            (
                include_str!("project_start.rs"),
                &["project_start", "project_save_as", "team_export"],
            ),
            (
                include_str!("bambda_ui.rs"),
                &["bambda_import", "bambda_export"],
            ),
            (
                include_str!("extensions_ui.rs"),
                &[
                    "extension_add",
                    "bcheck_load",
                    "bcheck_import",
                    "bcheck_export",
                ],
            ),
            (
                include_str!("sitemap_compare_ui.rs"),
                &["sitemap_compare_project_1", "sitemap_compare_project_2"],
            ),
            (
                include_str!("ui/intruder_tab.rs"),
                &["intruder_payload_load", "intruder_runtime_file"],
            ),
            (
                include_str!("intruder_ui.rs"),
                &["intruder_csv_export", "intruder_attack_file"],
            ),
            (include_str!("sequencer_ui.rs"), &["sequencer_load"]),
            (include_str!("scan_library_ui.rs"), &["scan_library_import"]),
            (
                include_str!("proxy_settings.rs"),
                &["ca_import_cert", "ca_import_key"],
            ),
            (
                include_str!("tools.rs"),
                &[
                    "client_cert_file",
                    "client_cert_key",
                    "project_options_file",
                ],
            ),
            (
                include_str!("settings_dialog.rs"),
                &["settings_file", "intruder_custom_lists"],
            ),
            (include_str!("report.rs"), &["report_save"]),
            (include_str!("ui/target.rs"), &["new_scan_api"]),
            (
                include_str!("ui/menus.rs"),
                &[
                    "burp_items_import",
                    "burp_project_import",
                    "burp_export_base",
                    "burp_export_out",
                ],
            ),
            (include_str!("analysis_ui.rs"), &["analysis_export"]),
        ] {
            let src = squash(src);
            for id in ids {
                assert!(src.contains(&format!("\"{id}\"")), "{id}");
            }
            assert_eq!(
                src.matches("file_chooser::path_field(").count(),
                ids.iter()
                    .filter(|id| !id.starts_with("sitemap_compare_project"))
                    .count()
                    + usize::from(ids[0].starts_with("sitemap_compare_project")),
                "{ids:?}: one chooser call per listed field"
            );
        }
    }
}
