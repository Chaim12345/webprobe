// R-11: Settings > Configuration library (list, new, edit, duplicate,
// delete, import, export Burp JSON) and the New scan dialog's "Select from
// library" (several configurations, applied in order onto the current scan
// settings, the last one winning per setting).
//
// Sources: Burp's built-in configurations (read from the user's Burp
// install, read-only), the user's own entries (WebProbe's data directory,
// one Burp JSON file each) and the project's entries (saved in the project
// file).

use crate::dialog::WindowExt as _;
use std::sync::atomic::Ordering;

use eframe::egui::{self, RichText, Ui};
use serde_json::Value;
use webprobe_core::scan_library::{self as lib, LibraryConfig};

use crate::App;
use crate::theme;

/// Where a library entry lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    BuiltIn,
    User,
    Project,
}

impl Source {
    fn label(self) -> &'static str {
        match self {
            Source::BuiltIn => "Built-in",
            Source::User => "User",
            Source::Project => "Project",
        }
    }
}

/// An entry being created or edited with the scan configuration editor.
pub struct Editing {
    source: Source,
    /// The entry's name before the edit (None for New).
    original: Option<String>,
    name: String,
    /// The entry's tree (unknown keys, description) the edit is written into.
    tree: Value,
    /// The settings the editor opened with, as a tree (what counts as changed).
    start: Value,
    config: webprobe_core::scan_config::ScanConfig,
    speed: u8,
    accuracy: u8,
}

#[derive(Default)]
pub struct LibraryState {
    loaded: bool,
    builtins: Vec<LibraryConfig>,
    /// Why built-ins are missing, or which files failed to load.
    notes: Vec<String>,
    user: Vec<LibraryConfig>,
    pub project: Vec<LibraryConfig>,
    selected: Option<(Source, String)>,
    editing: Option<Editing>,
    path: String,
    status: String,
    /// New scan: the chosen configurations, in order.
    pub launch: Vec<String>,
    launch_pick: String,
}

impl LibraryState {
    fn ensure_loaded(&mut self) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        self.notes.clear();
        self.builtins = webprobe_core::scan_library_builtin::builtins();
        let rep = lib::load_dir(&lib::user_dir());
        self.user = rep.configs;
        self.notes.extend(rep.errors);
    }

    /// The library configurations with live passive crawl settings
    /// (`crawler.live_passive_crawl`), by name, project first.
    pub fn live_crawl_configs(&mut self) -> Vec<(String, serde_json::Value)> {
        self.ensure_loaded();
        [Source::Project, Source::User, Source::BuiltIn]
            .iter()
            .flat_map(|s| self.list(*s).iter())
            .filter_map(|c| {
                let v = c.tree.pointer("/crawler/live_passive_crawl")?;
                Some((c.name.clone(), v.clone()))
            })
            .collect()
    }

    fn list(&self, source: Source) -> &Vec<LibraryConfig> {
        match source {
            Source::BuiltIn => &self.builtins,
            Source::User => &self.user,
            Source::Project => &self.project,
        }
    }

    /// Entry `name`, project first, then user, then built-in.
    pub fn find(&self, name: &str) -> Option<(Source, &LibraryConfig)> {
        [Source::Project, Source::User, Source::BuiltIn]
            .into_iter()
            .find_map(|s| self.list(s).iter().find(|c| c.name == name).map(|c| (s, c)))
    }

    fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = [Source::Project, Source::User, Source::BuiltIn]
            .iter()
            .flat_map(|s| self.list(*s).iter().map(|c| c.name.clone()))
            .collect();
        v.sort_by_key(|n| n.to_lowercase());
        v.dedup();
        v
    }

    fn unique_name(&self, base: &str) -> String {
        if self.find(base).is_none() {
            return base.to_string();
        }
        (2..)
            .map(|i| format!("{base} ({i})"))
            .find(|n| self.find(n).is_none())
            .unwrap_or_default()
    }

    /// Store `cfg` in `source` (User: on disk; Project: in memory, saved with
    /// the project), replacing `original` when renamed.
    fn store(
        &mut self,
        source: Source,
        original: Option<&str>,
        cfg: LibraryConfig,
    ) -> Result<(), String> {
        if source == Source::BuiltIn {
            return Err("built-in configurations are read-only".into());
        }
        let renamed = original.filter(|o| *o != cfg.name);
        if source == Source::User {
            let dir = lib::user_dir();
            // Two names can give one file: "a/b" and "a:b".
            let file = lib::file_name_for(&cfg.name);
            let same = |other: &str| {
                let other = lib::file_name_for(other);
                other == file
                    || cfg!(any(windows, target_os = "macos"))
                        && other.to_lowercase() == file.to_lowercase()
            };
            if let Some(other) = self
                .user
                .iter()
                .find(|c| c.name != cfg.name && Some(c.name.as_str()) != renamed && same(&c.name))
            {
                return Err(format!(
                    "\"{}\" would be kept in the file of \"{}\"; choose another name.",
                    cfg.name, other.name
                ));
            }
            match renamed {
                Some(old) => lib::rename_in_dir(&dir, old, &cfg),
                None => lib::save_to_dir(&dir, &cfg),
            }
            .map_err(|e| e.to_string())?;
        }
        let list = if source == Source::User {
            &mut self.user
        } else {
            &mut self.project
        };
        list.retain(|c| c.name != cfg.name && Some(c.name.as_str()) != renamed);
        list.push(cfg);
        list.sort_by_key(|c| c.name.to_lowercase());
        Ok(())
    }

    fn remove(&mut self, source: Source, name: &str) -> Result<(), String> {
        match source {
            Source::BuiltIn => return Err("built-in configurations are read-only".into()),
            Source::User => {
                lib::delete_from_dir(&lib::user_dir(), name).map_err(|e| e.to_string())?;
                self.user.retain(|c| c.name != name);
            }
            Source::Project => self.project.retain(|c| c.name != name),
        }
        Ok(())
    }
}

/// The project's library entries as saved in the project file.
pub fn project_entries(app: &App) -> Vec<webprobe_core::project::ProjectLibraryConfig> {
    app.dash
        .scan_lib
        .project
        .iter()
        .map(|c| webprobe_core::project::ProjectLibraryConfig {
            name: c.name.clone(),
            config: c.tree.clone(),
        })
        .collect()
}

/// Load a project's library entries and launch selection (malformed
/// entries are skipped and noted).
pub fn load_project_entries(
    app: &mut App,
    saved: &[webprobe_core::project::ProjectLibraryConfig],
    selection: &[String],
) {
    app.dash.scan_lib.project.clear();
    for e in saved {
        match lib::parse_config(&e.name, e.config.to_string().as_bytes(), false) {
            Ok(c) => app.dash.scan_lib.project.push(c),
            Err(err) => app.dash.scan_lib.notes.push(err.to_string()),
        }
    }
    app.dash.scan_lib.launch = selection.to_vec();
}

fn current(app: &App) -> (webprobe_core::scan_config::ScanConfig, u8, u8) {
    (
        webprobe_core::scan_config::shared_config(&app.shared)
            .lock()
            .clone(),
        app.shared.scan_cfg.speed.load(Ordering::SeqCst).min(2),
        app.shared.scan_cfg.accuracy.load(Ordering::SeqCst).min(2),
    )
}

fn confirm_delete_id() -> egui::Id {
    egui::Id::unique("scan_library_delete")
}

/// Settings > Configuration library.
pub fn library_page(app: &mut App, ui: &mut Ui) {
    app.dash.scan_lib.ensure_loaded();
    ui.label(RichText::new("Scan configurations: WebProbe's built-in ones, your own (kept with WebProbe) and the project's (kept in the project file). Built-in entries are read-only; duplicate one to change it. Settings WebProbe has no engine for are kept and listed as not applied.").size(12.0).color(theme::ink_faint()));
    for n in &app.dash.scan_lib.notes {
        ui.label(RichText::new(n).size(11.5).color(crate::theme::warn()));
    }
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        let sel = app.dash.scan_lib.selected.clone();
        let sel_entry = sel.as_ref().and_then(|(s, n)| {
            app.dash
                .scan_lib
                .list(*s)
                .iter()
                .find(|c| &c.name == n)
                .cloned()
                .map(|c| (*s, c))
        });
        if ui.button("New").clicked() {
            let (cur, speed, accuracy) = current(app);
            let start = webprobe_core::scan_config::config_to_tree(&cur, speed, accuracy);
            let name = app.dash.scan_lib.unique_name("New configuration");
            app.dash.scan_lib.editing = Some(Editing {
                source: Source::User,
                original: None,
                name,
                tree: serde_json::json!({}),
                start,
                config: cur,
                speed,
                accuracy,
            });
        }
        if ui
            .add_enabled(
                sel_entry
                    .as_ref()
                    .is_some_and(|(s, _)| *s != Source::BuiltIn),
                egui::Button::new("Edit"),
            )
            .clicked()
            && let Some((s, c)) = &sel_entry
        {
            app.dash.scan_lib.editing = Some(editing_for(
                app,
                *s,
                Some(c.name.clone()),
                c.name.clone(),
                c,
            ));
        }
        if ui
            .add_enabled(sel_entry.is_some(), egui::Button::new("Duplicate"))
            .clicked()
            && let Some((s, c)) = &sel_entry
        {
            let name = app
                .dash
                .scan_lib
                .unique_name(&format!("Copy of {}", c.name));
            let target = if *s == Source::Project {
                Source::Project
            } else {
                Source::User
            };
            let mut copy = c.clone();
            copy.name = name.clone();
            copy.built_in = false;
            match app.dash.scan_lib.store(target, None, copy) {
                Ok(()) => {
                    app.dash.scan_lib.status = format!("Duplicated as \"{name}\".");
                    app.dash.scan_lib.selected = Some((target, name));
                }
                Err(e) => app.dash.scan_lib.status = e,
            }
        }
        if ui
            .add_enabled(
                sel_entry
                    .as_ref()
                    .is_some_and(|(s, _)| *s != Source::BuiltIn),
                egui::Button::new("Delete"),
            )
            .clicked()
        {
            crate::confirm::open(ui.ctx(), confirm_delete_id());
        }
        if let Some((s, c)) = &sel_entry
            && crate::confirm::show(ui.ctx(), confirm_delete_id(), || crate::confirm::Confirm {
                title: "Delete configuration".into(),
                question: format!("Delete \"{}\"?", c.name),
                detail: "This cannot be undone.".into(),
                action: "Delete".into(),
            })
        {
            match app.dash.scan_lib.remove(*s, &c.name) {
                Ok(()) => {
                    app.dash.scan_lib.status = format!("Deleted \"{}\".", c.name);
                    app.dash.scan_lib.selected = None;
                }
                Err(e) => app.dash.scan_lib.status = e,
            }
        }
        if ui.button("Reload").clicked() {
            app.dash.scan_lib.loaded = false;
        }
    });
    ui.horizontal(|ui| {
        ui.label("File");
        crate::file_chooser::path_field(
            ui,
            "scan_library_import",
            &mut app.dash.scan_lib.path,
            "/path/to/config.json",
            360.0,
            crate::file_chooser::Mode::Any,
        );
        let existing =
            crate::file_chooser::names_a_file(ui, "scan_library_import", &app.dash.scan_lib.path);
        if ui
            .add_enabled(existing, egui::Button::new("Import"))
            .on_disabled_hover_text("Import needs an existing file")
            .on_hover_text("Import a Burp scan configuration (JSON) into your library")
            .clicked()
        {
            app.dash.scan_lib.status = import(app);
        }
        let sel = app.dash.scan_lib.selected.clone();
        let entry = sel.as_ref().and_then(|(s, n)| {
            app.dash
                .scan_lib
                .list(*s)
                .iter()
                .find(|c| &c.name == n)
                .cloned()
        });
        if ui
            .add_enabled(entry.is_some(), egui::Button::new("Export"))
            .on_hover_text("Write the selected configuration as Burp JSON")
            .clicked()
            && let Some(c) = entry
            && (app.dash.scan_lib.path.trim().is_empty()
                || crate::export_guard::may_write(
                    ui.ctx(),
                    "scan-library",
                    app.dash.scan_lib.path.trim(),
                ))
        {
            let path = app.dash.scan_lib.path.trim().to_string();
            app.dash.scan_lib.status = if path.is_empty() {
                "Enter a file path to export to.".into()
            } else {
                match std::fs::write(&path, c.to_burp_json()) {
                    Ok(()) => format!("Exported \"{}\" to {path}.", c.name),
                    Err(e) => format!("Export failed: {e}"),
                }
            };
        }
    });
    if !app.dash.scan_lib.status.is_empty() {
        ui.label(
            RichText::new(&app.dash.scan_lib.status)
                .size(12.0)
                .color(theme::ink_dim()),
        );
    }
    ui.add_space(4.0);
    let mut clicked: Option<(Source, String)> = None;
    egui::ScrollArea::vertical()
        .id_salt("scan_library")
        .max_height(360.0)
        .show(ui, |ui| {
            egui::Grid::new("scan_library_grid")
                .striped(crate::ui_prefs::striped())
                .num_columns(4)
                .spacing([14.0, 3.0])
                .show(ui, |ui| {
                    for h in ["Name", "Functions", "Source", "Not applied"] {
                        ui.label(RichText::new(h).strong().size(12.5));
                    }
                    ui.end_row();
                    for source in [Source::Project, Source::User, Source::BuiltIn] {
                        for c in app.dash.scan_lib.list(source) {
                            let is_sel = app
                                .dash
                                .scan_lib
                                .selected
                                .as_ref()
                                .is_some_and(|(s, n)| *s == source && *n == c.name);
                            if ui.selectable_label(is_sel, &c.name).clicked() {
                                clicked = Some((source, c.name.clone()));
                            }
                            let (crawl, audit) = c.functions();
                            ui.label(match (crawl, audit) {
                                (true, true) => "Crawling, Auditing",
                                (true, false) => "Crawling",
                                (false, true) => "Auditing",
                                _ => "",
                            });
                            ui.label(source.label());
                            let na = lib::not_applied(&[c]);
                            let r = ui.label(if na.is_empty() {
                                String::new()
                            } else {
                                webprobe_core::util::plurals(format!("{} setting(s)", na.len()))
                            });
                            if !na.is_empty() {
                                r.on_hover_text(na.join("\n"));
                            }
                            ui.end_row();
                        }
                    }
                });
        });
    if clicked.is_some() {
        app.dash.scan_lib.selected = clicked;
    }
    edit_window(app, ui.ctx());
}

fn editing_for(
    app: &App,
    source: Source,
    original: Option<String>,
    name: String,
    c: &LibraryConfig,
) -> Editing {
    let (cur, speed, accuracy) = current(app);
    let a = lib::apply(&[c], &cur, speed, accuracy);
    let start = webprobe_core::scan_config::config_to_tree(&a.config, a.speed, a.accuracy);
    Editing {
        source,
        original,
        name,
        tree: c.tree.clone(),
        start,
        config: a.config,
        speed: a.speed,
        accuracy: a.accuracy,
    }
}

fn import(app: &mut App) -> String {
    let path = app.dash.scan_lib.path.trim().to_string();
    if path.is_empty() {
        return "Enter the path of a Burp scan configuration (JSON) to import.".into();
    }
    let bytes = match std::fs::File::open(&path).and_then(|f| {
        use std::io::Read;
        let mut v = Vec::new();
        f.take(lib::MAX_CONFIG_BYTES as u64 + 1)
            .read_to_end(&mut v)
            .map(|_| v)
    }) {
        Ok(b) => b,
        Err(e) => return format!("Import failed: {e}"),
    };
    let stem = std::path::Path::new(&path)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "Imported configuration".into());
    let name = app.dash.scan_lib.unique_name(&stem);
    match lib::parse_config(&name, &bytes, false) {
        Ok(c) => match app.dash.scan_lib.store(Source::User, None, c) {
            Ok(()) => {
                app.dash.scan_lib.selected = Some((Source::User, name.clone()));
                format!("Imported \"{name}\" into your library.")
            }
            Err(e) => format!("Import failed: {e}"),
        },
        Err(e) => format!("Import failed: {e}"),
    }
}

fn edit_window(app: &mut App, ctx: &egui::Context) {
    let Some(mut ed) = app.dash.scan_lib.editing.take() else {
        return;
    };
    let mut open = true;
    let mut done: Option<bool> = None;
    crate::dialog::window("Scan configuration")
        .default_pos(theme::window_pos(ctx))
        .default_width(640.0)
        .show_dialog(ctx, &mut open, |ui| {
            ui.horizontal(|ui| {
                ui.label("Name");
                ui.add(egui::TextEdit::singleline(&mut ed.name).desired_width(320.0));
                if ed.original.is_none() {
                    ui.radio_value(&mut ed.source, Source::User, "User library");
                    ui.radio_value(&mut ed.source, Source::Project, "Project");
                }
            });
            for (label, v, names) in [
                ("Audit speed", &mut ed.speed, ["Fast", "Normal", "Thorough"]),
                (
                    "Audit accuracy",
                    &mut ed.accuracy,
                    [
                        "Minimize false negatives",
                        "Normal",
                        "Minimize false positives",
                    ],
                ),
            ] {
                ui.horizontal(|ui| {
                    ui.label(format!("{label}:"));
                    for (i, n) in names.iter().enumerate() {
                        ui.radio_value(v, i as u8, *n);
                    }
                });
            }
            let probe = LibraryConfig {
                name: ed.name.clone(),
                tree: ed.tree.clone(),
                built_in: false,
            };
            let na = lib::not_applied(&[&probe]);
            if !na.is_empty() {
                egui::CollapsingHeader::new(webprobe_core::util::plurals(format!(
                    "{} setting(s) kept but not applied by WebProbe",
                    na.len()
                )))
                .id_salt("na")
                .show(ui, |ui| {
                    for l in &na {
                        ui.label(RichText::new(l).size(11.5).color(theme::ink_faint()));
                    }
                });
            }
            egui::ScrollArea::vertical()
                .id_salt("lib_editor")
                .max_height(460.0)
                .show(ui, |ui| {
                    crate::scan_config_ui::scan_config_editor(ui, &mut ed.config, "library");
                });
            ui.horizontal(|ui| {
                if ui.button("Save").clicked() {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    done = Some(false);
                }
            });
        });
    match (open, done) {
        (_, Some(true)) => {
            let edited =
                webprobe_core::scan_config::config_to_tree(&ed.config, ed.speed, ed.accuracy);
            let tree = lib::with_settings(&ed.tree, &edited, &ed.start);
            let name = ed.name.trim().to_string();
            let clash = app
                .dash
                .scan_lib
                .list(ed.source)
                .iter()
                .any(|c| c.name == name)
                && ed.original.as_deref() != Some(name.as_str());
            if name.is_empty() || clash {
                app.dash.scan_lib.status = if name.is_empty() {
                    "A configuration needs a name.".into()
                } else {
                    format!("\"{name}\" already exists there.")
                };
                app.dash.scan_lib.editing = Some(ed);
                return;
            }
            let cfg = LibraryConfig {
                name: name.clone(),
                tree,
                built_in: false,
            };
            match app
                .dash
                .scan_lib
                .store(ed.source, ed.original.as_deref(), cfg)
            {
                Ok(()) => {
                    app.dash.scan_lib.status = format!("Saved \"{name}\".");
                    app.dash.scan_lib.selected = Some((ed.source, name));
                }
                Err(e) => {
                    app.dash.scan_lib.status = e;
                    app.dash.scan_lib.editing = Some(ed);
                }
            }
        }
        (true, None) => app.dash.scan_lib.editing = Some(ed),
        _ => {}
    }
}

/// New scan dialog: "Select from library", several configurations in
/// order. Returns nothing; the choice is in `app.scan_lib.launch`.
pub fn launch_picker(app: &mut App, ui: &mut Ui) {
    picker(
        app,
        ui,
        "Configurations are applied in order onto the current scan settings; where two set the same setting, the later one wins. The result becomes the current scan configuration (Settings > Scanner).",
    );
}

/// [`launch_picker`] with its explanation given (a live task's settings stay
/// with the task).
pub fn picker(app: &mut App, ui: &mut Ui, note: &str) {
    app.dash.scan_lib.ensure_loaded();
    ui.label(RichText::new("Scan configuration").strong().size(13.0));
    ui.label(RichText::new(note).size(11.5).color(theme::ink_hint()));
    let mut remove = None;
    let mut swap = None;
    let n = app.dash.scan_lib.launch.len();
    for (i, name) in app.dash.scan_lib.launch.iter().enumerate() {
        ui.horizontal(|ui| {
            ui.label(format!("{}. {name}", i + 1));
            if app.dash.scan_lib.find(name).is_none() {
                ui.label(
                    RichText::new("(not in the library)")
                        .size(11.5)
                        .color(crate::theme::warn()),
                );
            }
            if ui
                .add_enabled(i > 0, egui::Button::new("Up").small())
                .clicked()
            {
                swap = Some((i - 1, i));
            }
            if ui
                .add_enabled(i + 1 < n, egui::Button::new("Down").small())
                .clicked()
            {
                swap = Some((i, i + 1));
            }
            if ui.small_button("Remove").clicked() {
                remove = Some(i);
            }
        });
    }
    if let Some((a, b)) = swap {
        app.dash.scan_lib.launch.swap(a, b);
    }
    if let Some(i) = remove {
        app.dash.scan_lib.launch.remove(i);
    }
    ui.horizontal(|ui| {
        let names = app.dash.scan_lib.names();
        let shown = if app.dash.scan_lib.launch_pick.is_empty() {
            "Select from library".to_string()
        } else {
            app.dash.scan_lib.launch_pick.clone()
        };
        // Tall enough for the built-in configurations and the project's own
        // below them without scrolling the list.
        egui::ComboBox::from_id_salt("launch_pick")
            .selected_text(shown)
            .width(320.0)
            .height(480.0)
            .show_ui(ui, |ui| {
                for nm in names {
                    ui.selectable_value(&mut app.dash.scan_lib.launch_pick, nm.clone(), nm);
                }
            });
        if ui
            .add_enabled(
                !app.dash.scan_lib.launch_pick.is_empty(),
                egui::Button::new("Add"),
            )
            .clicked()
        {
            let pick = std::mem::take(&mut app.dash.scan_lib.launch_pick);
            app.dash.scan_lib.launch.push(pick);
        }
    });
    let chosen: Vec<&LibraryConfig> = app
        .dash
        .scan_lib
        .launch
        .iter()
        .filter_map(|n| app.dash.scan_lib.find(n).map(|(_, c)| c))
        .collect();
    let na = lib::not_applied(&chosen);
    if !na.is_empty() {
        egui::CollapsingHeader::new(webprobe_core::util::plurals(format!(
            "{} setting(s) not applied by WebProbe",
            na.len()
        )))
        .id_salt("launch_na")
        .show(ui, |ui| {
            for l in &na {
                ui.label(RichText::new(l).size(11.5).color(theme::ink_faint()));
            }
        });
    }
}

/// The scanner settings a New scan runs with: the launch selection applied
/// over the current settings, and the names applied. They go with the task
/// and are put in force when it starts (#875), so a scan still running is
/// not switched to them, and a scan queued earlier keeps its own.
pub fn launch_settings(app: &App) -> (webprobe_core::tasks::TaskScanSettings, Vec<String>) {
    let current = webprobe_core::tasks::TaskScanSettings::current(&app.shared);
    let chosen: Vec<LibraryConfig> = app
        .dash
        .scan_lib
        .launch
        .iter()
        .filter_map(|n| app.dash.scan_lib.find(n).map(|(_, c)| c.clone()))
        .collect();
    if chosen.is_empty() {
        return (current, Vec::new());
    }
    let refs: Vec<&LibraryConfig> = chosen.iter().collect();
    let a = lib::apply(&refs, &current.config, current.speed, current.accuracy);
    for l in lib::not_applied(&refs) {
        app.shared.log(&format!("Scan configuration: {l}"));
    }
    (
        webprobe_core::tasks::TaskScanSettings {
            config: a.config,
            speed: a.speed,
            accuracy: a.accuracy,
            ..current
        },
        chosen.into_iter().map(|c| c.name).collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use webprobe_core::net;

    /// #1698: Escape closes the configuration editor and saves nothing.
    #[test]
    fn escape_closes_the_configuration_editor() {
        webprobe_active_checks::register();
        webprobe_passive_checks::register();
        let mut app = App::new(net::Shared::in_memory());
        let ctx = egui::Context::default();
        let (config, speed, accuracy) = current(&app);
        app.dash.scan_lib.editing = Some(Editing {
            source: Source::User,
            original: None,
            name: "escape test".into(),
            tree: serde_json::json!({}),
            start: webprobe_core::scan_config::config_to_tree(&config, speed, accuracy),
            config,
            speed,
            accuracy,
        });
        crate::dialog::testing::frames_then_escape(&ctx, |ui| edit_window(&mut app, ui.ctx()));
        assert!(app.dash.scan_lib.editing.is_none());
    }

    /// One frame of the New scan dialog's library picker with `events`;
    /// every text shape drawn and where.
    fn frame(
        app: &mut App,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> Vec<(String, egui::Rect)> {
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(900.0, 700.0),
            )),
            events,
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| {
            egui::CentralPanel::default().show(ui, |ui| launch_picker(app, ui));
        });
        let mut texts = Vec::new();
        for cs in &out.shapes {
            if let egui::epaint::Shape::Text(t) = &cs.shape {
                texts.push((t.galley.text().to_string(), t.visual_bounding_rect()));
            }
        }
        out.drop_without_applying_deltas();
        texts
    }

    /// Click the drawn text `label` (the first one with exactly that text).
    fn click(app: &mut App, ctx: &egui::Context, label: &str) {
        let texts = frame(app, ctx, vec![]);
        let at = texts
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label:?} is not drawn: {texts:?}"))
            .1
            .center();
        let press = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        frame(app, ctx, vec![egui::Event::PointerMoved(at)]);
        frame(app, ctx, vec![press(true)]);
        frame(app, ctx, vec![press(false)]);
        frame(app, ctx, vec![]);
    }

    /// #1303: the New scan dialog's "Select from library" driven with real
    /// pointer clicks. Two project configurations are picked in order, the
    /// order can be changed, and the scan settings applied are the
    /// configurations in that order over the current ones, the later one
    /// winning where both set a setting.
    #[test]
    fn the_new_scan_library_picker_applies_the_chosen_configurations_in_order() {
        let mut app = App::new(net::Shared::in_memory());
        let ctx = egui::Context::default();
        // Load first (as the dialog does), then add the project's entries.
        app.dash.scan_lib.ensure_loaded();
        // Without the built-ins the picker shows only this test's entries,
        // all inside the dropdown's height.
        app.dash.scan_lib.builtins.clear();
        app.dash.scan_lib.project = vec![
            LibraryConfig {
                name: "Deep crawl, fast".into(),
                tree: serde_json::json!({
                    "crawler": {"crawl_optimization": {"maximum_link_depth": 9}},
                    "scanner": {"audit_optimization": {"scan_speed": "fast"}}
                }),
                built_in: false,
            },
            LibraryConfig {
                name: "Thorough audit".into(),
                tree: serde_json::json!({
                    "scanner": {"audit_optimization": {"scan_speed": "thorough"}}
                }),
                built_in: false,
            },
        ];
        for name in ["Deep crawl, fast", "Thorough audit"] {
            click(&mut app, &ctx, "Select from library");
            click(&mut app, &ctx, name);
            assert_eq!(app.dash.scan_lib.launch_pick, name);
            click(&mut app, &ctx, "Add");
        }
        assert_eq!(
            app.dash.scan_lib.launch,
            ["Deep crawl, fast", "Thorough audit"]
        );
        let texts = frame(&mut app, &ctx, vec![]);
        assert!(
            texts.iter().any(|(t, _)| t == "1. Deep crawl, fast"),
            "{texts:?}"
        );
        // Both set the speed: the later one (thorough, 2) wins; the depth
        // comes from the first.
        let (settings, applied) = launch_settings(&app);
        assert_eq!(applied, ["Deep crawl, fast", "Thorough audit"]);
        assert_eq!(settings.config.crawl.max_depth, 9);
        assert_eq!(settings.speed, 2);
        // "Down" on the first entry swaps them: now fast (0) wins.
        click(&mut app, &ctx, "Down");
        assert_eq!(
            app.dash.scan_lib.launch,
            ["Thorough audit", "Deep crawl, fast"]
        );
        let (settings, _) = launch_settings(&app);
        assert_eq!(settings.speed, 0);
        assert_eq!(settings.config.crawl.max_depth, 9);
        // "Remove" drops one; the scan runs with the other alone.
        click(&mut app, &ctx, "Remove");
        assert_eq!(app.dash.scan_lib.launch, ["Deep crawl, fast"]);
    }
}
