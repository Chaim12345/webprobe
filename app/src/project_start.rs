//! Choosing a project: the start window shown at launch and the Project
//! menu's New / Open / Recent items (Burp's startup wizard: temporary
//! project, new project on disk, open existing, recent list).

use crate::dialog::WindowExt as _;
use eframe::egui::{self, RichText, Ui};
use webprobe_core::project_files;

use crate::App;
use crate::feedback::{self, Level};
use crate::theme;

/// State of the project chooser.
#[derive(Default)]
pub struct Chooser {
    pub open: bool,
    /// Shown at launch (adds "Continue with the current project").
    pub at_start: bool,
    path: String,
    /// Burp's "Name" for a new project on disk (`newProjectNameTextBox`):
    /// with no file chosen, the file is named from it.
    name: String,
    /// A new project named here is a database (`.wpdb`) unless this is
    /// ticked (#1694).
    single_file: bool,
    checked: Option<(String, Result<project_files::Summary, String>)>,
    /// F-26 "Connect to team server" state: address and bearer token, the
    /// fetched project list, the pick, and the last connect error.
    team_addr: String,
    team_token: String,
    team_projects: Vec<(String, String, String)>,
    team_sel: Option<usize>,
    team_error: Option<String>,
}

/// Burp's file name for a new project called `name` (burp.Zb4p / Ziqt):
/// each of `/ \ ? % * : | " < >` and each run of ASCII whitespace becomes
/// `-`, and the date is put in front unless the name already starts with
/// one: "My scan" on 2026-12-09 is `2026-12-09-My-scan.burp`. WebProbe keeps
/// times in UTC, so the date is UTC.
pub fn project_file_name(name: &str, today: time::Date) -> String {
    let mut clean = String::with_capacity(name.len());
    let mut in_space = false;
    for ch in name.chars() {
        // Java's `\s`: space, tab, newline, vertical tab, form feed, return.
        if matches!(ch, ' ' | '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r') {
            if !in_space {
                clean.push('-');
            }
            in_space = true;
            continue;
        }
        in_space = false;
        clean.push(if "/\\?%*:|\"<>".contains(ch) { '-' } else { ch });
    }
    let b = name.as_bytes();
    // Burp's `^\d\d\d\d-\d\d-\d\d.*$`: Java's `.` stops at line breaks.
    let dated = b.len() >= 10
        && b[..10].iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
        && !name[10..].contains(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}']);
    if dated {
        format!("{clean}.burp")
    } else {
        format!(
            "{:04}-{:02}-{:02}-{clean}.burp",
            today.year(),
            u8::from(today.month()),
            today.day()
        )
    }
}

/// The file for a new project called `name`: a database (`.wpdb`, #1694)
/// unless `single_file`, which gives Burp's `.burp` name.
pub fn new_project_file(name: &str, today: time::Date, single_file: bool) -> String {
    let burp = project_file_name(name, today);
    if single_file {
        return burp;
    }
    format!(
        "{}.{}",
        burp.strip_suffix(".burp").unwrap_or(&burp),
        webprobe_core::project::db::EXTENSION
    )
}

/// The project WebProbe keeps in `data_dir` when none is named: the JSON
/// file an earlier version left there, or else a database, whose
/// once-a-minute save writes only what changed (#1694).
pub fn default_project_file(data_dir: &std::path::Path) -> std::path::PathBuf {
    let json = data_dir.join("webprobe-project.json");
    if json.exists() {
        return json;
    }
    data_dir.join(format!(
        "webprobe-project.{}",
        webprobe_core::project::db::EXTENSION
    ))
}

fn after_switch(app: &mut App, path: &str, what: &str) {
    app.hist.cache_key.clear();
    app.target.site_cache_key.clear();
    app.hist.sel = None;
    // The unit tests switch to throwaway projects in the temp folder; those
    // must not reach the user's recent list (~/.config/webprobe).
    if !cfg!(test) {
        project_files::note_used(path);
    }
    // Switching projects drops any team attach (F-26): the new project is
    // a different document than the one the server holds.
    app.proj.team = None;
    // The session now belongs to a project that loaded.
    app.proj.load_failed = false;
    app.proj.status = what.to_string();
    feedback::toast(Level::Success, format!("{what}: {path}"));
}

/// Save the session being left, when it has somewhere to go. A failed save
/// fails the switch: the current project keeps its contents and path.
/// WEBPROBE_NO_AUTOSAVE stays a deliberate opt-out and never blocks a switch.
fn save_current(app: &mut App) -> Result<(), String> {
    if std::env::var_os("WEBPROBE_NO_AUTOSAVE").is_some() {
        return Ok(());
    }
    // The session never loaded from this path: saving it over the file would
    // replace a project that could not be read (or a file we never had).
    if app.proj.load_failed {
        return Ok(());
    }
    // Attached to a team server, the server holds the project (F-26 section
    // 9): there is nothing local to save.
    if app.proj.team.is_some() {
        return Ok(());
    }
    crate::project_io::save_project(app, true)
        .map_err(|e| format!("the current project could not be saved ({e})"))
}

/// A project file being read off the UI thread.
pub struct Opening {
    pub path: String,
    result: std::sync::Arc<
        webprobe_core::sync::Mutex<Option<Result<webprobe_core::project::ProjectData, String>>>,
    >,
}

/// [`open`] without holding up the window: the file is read and checked
/// on a worker thread, and [`poll_opening`] switches over when it is
/// ready. A second open while one is being read is refused.
pub fn open_in_background(app: &mut App, path: &str) -> Result<(), String> {
    if let Some(o) = &app.proj.opening {
        return Err(format!("{} is still being opened", o.path));
    }
    let result = std::sync::Arc::new(webprobe_core::sync::Mutex::new(None));
    let (slot, file) = (result.clone(), std::path::PathBuf::from(path));
    let read = move || {
        let loaded = project_files::checked_load(&file)
            .map(|(_, data)| data)
            .map_err(String::from);
        *slot.lock() = Some(loaded);
    };
    if webprobe_core::util::try_spawn_named("project-open", read).is_err() {
        // No thread to read on: open on this one.
        return open(app, path);
    }
    app.proj.status = format!("Opening {path}...");
    app.proj.opening = Some(Opening {
        path: path.to_string(),
        result,
    });
    Ok(())
}

/// Finish an [`open_in_background`] once its file has been read; called
/// every frame. Returns true while a project is still being read.
pub fn poll_opening(app: &mut App) -> bool {
    let Some(opening) = &app.proj.opening else {
        return false;
    };
    let Some(loaded) = opening.result.lock().take() else {
        return true;
    };
    let path = app.proj.opening.take().map(|o| o.path).unwrap_or_default();
    match loaded.and_then(|data| switch_to(app, &path, data)) {
        Ok(()) => {
            app.proj.chooser.open = false;
            app.proj.chooser.checked = None;
        }
        Err(e) => {
            app.proj.status = e.clone();
            feedback::toast(Level::Error, e);
        }
    }
    false
}

/// Open an existing project after checking it. A damaged file is refused and
/// the current session is left as it was. The destination is loaded into
/// memory before anything about the running session changes; only an open
/// that checked, saved and loaded successfully switches over. The save runs
/// before the load so that opening the file that is already current loads
/// what the save just wrote, not the older on-disk state.
pub fn open(app: &mut App, path: &str) -> Result<(), String> {
    let (_, checked) = project_files::checked_load(std::path::Path::new(path))?;
    switch_to(app, path, checked)
}

/// Leave the current session for the project at `path`, whose file was
/// just read as `checked`.
fn switch_to(
    app: &mut App,
    path: &str,
    checked: webprobe_core::project::ProjectData,
) -> Result<(), String> {
    let p = std::path::Path::new(path);
    // Saving the session being left can only change the file being opened
    // when they are the same file; any other project is read once.
    let same_file = match (
        std::fs::canonicalize(p),
        std::fs::canonicalize(&app.proj.path),
    ) {
        (Ok(a), Ok(b)) => a == b || same_inode(&a, &b),
        // The current project has no file yet: nothing to collide with.
        (Ok(_), Err(_)) if !taken(&app.proj.path) => false,
        // Not resolvable: read again, as if it could be the same.
        _ => true,
    };
    save_current(app)?;
    let data = if same_file {
        drop(checked);
        webprobe_core::project::load(p).map_err(|e| format!("{path}: {e}"))?
    } else {
        checked
    };
    app.proj.path = path.to_string();
    crate::project_io::apply_project(app, &data, true);
    after_switch(app, path, "Opened project");
    Ok(())
}

/// Two names of one file (hard links): a database project is written in
/// place, so a save through one name changes the other.
fn same_inode(a: &std::path::Path, b: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        matches!(
            (std::fs::metadata(a), std::fs::metadata(b)),
            (Ok(x), Ok(y)) if x.dev() == y.dev() && x.ino() == y.ino()
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

/// Something is at `path`, a dangling symlink included (a save would write
/// through it).
fn taken(path: &str) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// `path` as an absolute path with its directory resolved, for comparing two
/// spellings of one file whether or not the file exists.
fn resolved(path: &str) -> std::path::PathBuf {
    let p = std::path::Path::new(path);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    if let Ok(full) = abs.canonicalize() {
        return full;
    }
    match (abs.parent(), abs.file_name()) {
        (Some(dir), Some(name)) => dir
            .canonicalize()
            .unwrap_or_else(|_| dir.to_path_buf())
            .join(name),
        _ => abs,
    }
}

/// Start an empty project saved at `path` (or a temporary one when `None`).
/// The destination is checked and the current session saved before anything
/// is replaced; a refused path or a failed save leaves the running session
/// as it is (contents and path).
pub fn new_project(app: &mut App, path: Option<&str>) -> Result<(), String> {
    if let Some(p) = path {
        // Compared as resolved paths: "./x.json" and "x.json" are one file,
        // also when it does not exist yet.
        if resolved(p) == resolved(&app.proj.path) {
            return Err(format!("{p} is the current project"));
        }
        if taken(p) {
            return Err(format!(
                "{p} already exists: open it instead, or choose another name"
            ));
        }
    }
    save_current(app)?;
    // Saving the outgoing session may have created the destination (an
    // unseen alias of the current path, or another process in between).
    if let Some(p) = path
        && taken(p)
    {
        return Err(format!(
            "{p} already exists: open it instead, or choose another name"
        ));
    }
    // Claim the destination atomically before the session is replaced: if
    // another process created it since the check, this fails and nothing has
    // changed. Later saves replace this file, which is now ours.
    if let Some(p) = path {
        webprobe_core::project::save_new(
            std::path::Path::new(p),
            &webprobe_core::project::ProjectData::new_project(),
        )
        .map_err(|e| format!("{p} could not be created ({e})"))?;
    }
    let target = match path {
        Some(p) => p.to_string(),
        None => std::env::temp_dir()
            .join(format!(
                "webprobe-temporary-{}-{}.json",
                std::process::id(),
                webprobe_core::util::now_secs()
            ))
            .display()
            .to_string(),
    };
    // A new project replaces the session, unlike settings import/defaults,
    // which deliberately keep traffic and tool contents.
    crate::project_io::apply_project(
        app,
        &webprobe_core::project::ProjectData::new_project(),
        true,
    );
    app.proj.path = target.clone();
    // #642: a new project's own id, before its first save.
    webprobe_core::ext_calls::open_project_identity(&app.shared, &target, None);
    if path.is_some() {
        // The switch has happened, so a failed first save can only be
        // reported, not aborted.
        let _ = crate::project_io::save_project(app, true);
        after_switch(app, &target, "New project");
    } else {
        app.hist.cache_key.clear();
        app.target.site_cache_key.clear();
        app.hist.sel = None;
        app.proj.load_failed = false;
        app.proj.status = "temporary project".into();
        feedback::toast(Level::Success, "Temporary project started");
    }
    Ok(())
}

/// What the start dialog asks the app to do next.
type StartAction = Box<dyn FnOnce(&mut App) -> Result<(), String>>;

fn summary_line(s: &project_files::Summary) -> String {
    webprobe_core::util::plurals(format!(
        "{} request(s), {} issue(s), {} Repeater tab(s); saved {}; {} KB",
        s.history,
        s.issues,
        s.repeater_tabs,
        if s.saved_at > 0 {
            crate::timefmt::history_time(s.saved_at)
        } else {
            "unknown".into()
        },
        s.bytes / 1024
    ))
}

pub fn window(app: &mut App, ctx: &egui::Context) {
    if !app.proj.chooser.open {
        return;
    }
    let mut shown = true;
    let mut action: Option<StartAction> = None;
    let title = if app.proj.chooser.at_start {
        "Welcome to WebProbe"
    } else {
        "Project"
    };
    crate::dialog::window(title)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .show_dialog(ctx, &mut shown, |ui: &mut Ui| {
            ui.set_width(560.0);
            if app.proj.chooser.at_start {
                ui.label(RichText::new("Current project").strong());
                ui.monospace(&app.proj.path);
                if ui.button("Continue with this project").clicked() {
                    action = Some(Box::new(|_| Ok(())));
                }
                ui.separator();
            }
            if ui
                .button("Temporary project")
                .on_hover_text("Nothing is saved unless you save the project later")
                .clicked()
            {
                action = Some(Box::new(|app| new_project(app, None)));
            }
            ui.add_space(6.0);
            ui.label(
                RichText::new("New project on disk, or open an existing project file").strong(),
            );
            ui.horizontal(|ui| {
                crate::file_chooser::path_field(
                    ui,
                    "project_start",
                    &mut app.proj.chooser.path,
                    "/path/to/project.json",
                    360.0,
                    crate::file_chooser::Mode::Any,
                );
                let existing =
                    crate::file_chooser::names_a_file(ui, "project_start", &app.proj.chooser.path);
                let path = app.proj.chooser.path.trim().to_string();
                if ui
                    .add_enabled(!path.is_empty(), egui::Button::new("Check"))
                    .clicked()
                {
                    let r = project_files::check(std::path::Path::new(&path))
                        .map_err(|e| e.to_string());
                    app.proj.chooser.checked = Some((path.clone(), r));
                }
                if ui
                    .add_enabled(existing, egui::Button::new("Open"))
                    .on_disabled_hover_text("Open needs an existing project file")
                    .clicked()
                {
                    let p = path.clone();
                    action = Some(Box::new(move |app| open_in_background(app, &p)));
                }
                let name = app.proj.chooser.name.trim().to_string();
                if ui
                    .add_enabled(
                        !path.is_empty() || !name.is_empty(),
                        egui::Button::new("New"),
                    )
                    .on_disabled_hover_text("Enter a name or choose a file for the new project")
                    .clicked()
                {
                    // Burp: with no file chosen, the name gives the file.
                    let p = if path.is_empty() {
                        new_project_file(
                            &name,
                            time::OffsetDateTime::now_utc().date(),
                            app.proj.chooser.single_file,
                        )
                    } else {
                        path.clone()
                    };
                    action = Some(Box::new(move |app| new_project(app, Some(&p))));
                }
            });
            ui.horizontal(|ui| {
                ui.label("Name:");
                ui.add(
                    egui::TextEdit::singleline(&mut app.proj.chooser.name)
                        .desired_width(240.0)
                        .hint_text("name of the new project"),
                );
                let name = app.proj.chooser.name.trim();
                if !name.is_empty() && app.proj.chooser.path.trim().is_empty() {
                    ui.label(
                        RichText::new(format!(
                            "File: {}",
                            new_project_file(
                                name,
                                time::OffsetDateTime::now_utc().date(),
                                app.proj.chooser.single_file
                            )
                        ))
                        .size(12.0)
                        .color(theme::ink_dim()),
                    );
                }
            });
            ui.checkbox(
                &mut app.proj.chooser.single_file,
                "Store a project named here as a single .burp file",
            );
            ui.label(
                RichText::new(
                    "A new project is a database (.wpdb) unless that is ticked or the file is named otherwise: each save writes only the history items that changed, and the 1 GB limit of a single-file project does not apply.",
                )
                .size(12.0)
                .color(theme::ink_dim()),
            );
            if let Some(o) = &app.proj.opening {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new(format!("Opening {}...", o.path)).size(12.0));
                });
            }
            if let Some((p, r)) = &app.proj.chooser.checked {
                let (text, colour) = match r {
                    Ok(s) => (format!("{p}: {}", summary_line(s)), theme::ink_dim()),
                    Err(e) => (e.clone(), crate::theme::bad()),
                };
                ui.label(RichText::new(text).size(12.0).color(colour));
            }
            // F-26 section 9: attach to a team server. Phase 1 is loopback
            // with a bearer token, from a clean session only (R8).
            ui.add_space(6.0);
            ui.label(RichText::new("Team server").strong());
            if let Some(team) = app.proj.team.as_ref() {
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "Attached to {} project {}",
                        team.address(),
                        team.project_id()
                    ));
                    if ui.button("Disconnect").clicked() {
                        action = Some(Box::new(|app| {
                            crate::team_ui::disconnect(app);
                            Ok(())
                        }));
                    }
                });
                if !team.online() {
                    ui.label(
                        RichText::new(format!("Offline: {}", team.offline_reason()))
                            .size(12.0)
                            .color(crate::theme::bad()),
                    );
                }
                // F-26 section 7: who changed what, from the server's
                // audit log.
                ui.add_space(4.0);
                ui.label(RichText::new("Audit log").strong());
                let mut load = None;
                let mut export = false;
                if let Some(team) = app.proj.team.as_mut() {
                    ui.horizontal(|ui| {
                        ui.label("User");
                        ui.add(
                            egui::TextEdit::singleline(&mut team.audit_user).desired_width(120.0),
                        );
                        let idle = !team.audit_is_loading();
                        if ui.add_enabled(idle, egui::Button::new("Load")).clicked() {
                            load = Some(false);
                        }
                        // One bounded page at a time; older rows on demand.
                        if team.audit_has_older()
                            && ui
                                .add_enabled(idle, egui::Button::new("Load older"))
                                .clicked()
                        {
                            load = Some(true);
                        }
                        if !idle {
                            ui.spinner();
                        }
                    });
                    ui.horizontal(|ui| {
                        crate::file_chooser::path_field(
                            ui,
                            "team_export",
                            &mut team.export_path,
                            "project-with-audit.json",
                            260.0,
                            crate::file_chooser::Mode::Save,
                        );
                        export = ui
                            .button("Export with audit log")
                            .on_hover_text("Admins only: the project plus its full audit log")
                            .clicked();
                    });
                    if !team.audit_error.is_empty() {
                        ui.label(
                            RichText::new(&team.audit_error)
                                .size(12.0)
                                .color(crate::theme::bad()),
                        );
                    }
                    egui::ScrollArea::vertical()
                        .id_salt("team_audit")
                        .max_height(160.0)
                        .show(ui, |ui| {
                            egui::Grid::new("team_audit_rows")
                                .striped(crate::ui_prefs::striped())
                                .show(ui, |ui| {
                                    for h in ["#", "User", "Operation", "Item", "Value"] {
                                        ui.label(RichText::new(h).strong());
                                    }
                                    ui.end_row();
                                    for row in &team.audit_rows {
                                        for cell in row {
                                            ui.label(cell);
                                        }
                                        ui.end_row();
                                    }
                                });
                        });
                }
                if let Some(older) = load {
                    action = Some(Box::new(move |app| {
                        crate::team_ui::load_audit(app, older);
                        Ok(())
                    }));
                }
                if export {
                    action = Some(Box::new(crate::team_ui::export_with_audit));
                }
            } else {
                let clean = crate::team_ui::session_is_clean(app);
                ui.horizontal(|ui| {
                    ui.label("Address:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.proj.chooser.team_addr)
                            .desired_width(170.0)
                            .hint_text(crate::team_ui::DEFAULT_TEAM_ADDR),
                    );
                    ui.label("Token:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.proj.chooser.team_token)
                            .desired_width(140.0)
                            .password(true),
                    );
                    let have_token = !app.proj.chooser.team_token.trim().is_empty();
                    if ui
                        .add_enabled(clean && have_token, egui::Button::new("List projects"))
                        .on_disabled_hover_text(if clean {
                            "Enter the bearer token"
                        } else {
                            "Attach needs a clean session: save or close the current project"
                        })
                        .clicked()
                    {
                        let client = webprobe_teamclient::TeamClient::new(
                            crate::team_ui::team_address(&app.proj.chooser.team_addr),
                            app.proj.chooser.team_token.trim(),
                        );
                        match client.list_projects() {
                            Ok(list) => {
                                app.proj.chooser.team_projects =
                                    crate::team_ui::project_rows(&list);
                                app.proj.chooser.team_sel = None;
                                app.proj.chooser.team_error = None;
                            }
                            Err(e) => {
                                app.proj.chooser.team_projects.clear();
                                app.proj.chooser.team_error = Some(e.to_string());
                            }
                        }
                    }
                });
                for (i, (id, by, role)) in app.proj.chooser.team_projects.iter().enumerate() {
                    let picked = app.proj.chooser.team_sel == Some(i);
                    if ui
                        .selectable_label(picked, format!("{id}  (by {by}, your role: {role})"))
                        .clicked()
                    {
                        app.proj.chooser.team_sel = Some(i);
                    }
                }
                let attach = app
                    .proj
                    .chooser
                    .team_sel
                    .and_then(|i| app.proj.chooser.team_projects.get(i).map(|p| p.0.clone()));
                if let Some(e) = &app.proj.chooser.team_error {
                    ui.label(
                        RichText::new(e)
                            .size(12.0)
                            .color(crate::theme::bad()),
                    );
                }
                if ui
                    .add_enabled(attach.is_some(), egui::Button::new("Connect"))
                    .on_disabled_hover_text("List the server's projects and pick one")
                    .clicked()
                {
                    let addr = crate::team_ui::team_address(&app.proj.chooser.team_addr);
                    let tok = app.proj.chooser.team_token.trim().to_string();
                    let pid = attach.expect("the button is enabled only with a pick");
                    action = Some(Box::new(move |app| {
                        crate::team_ui::connect(app, &addr, &tok, &pid)
                    }));
                }
            }
            let recent = project_files::recent_file()
                .map(|f| project_files::load_recent(&f))
                .unwrap_or_default();
            if !recent.is_empty() {
                ui.add_space(6.0);
                ui.label(RichText::new("Recent projects").strong());
                for p in recent {
                    let exists = std::path::Path::new(&p).is_file();
                    ui.horizontal(|ui| {
                        let label = RichText::new(&p).monospace().size(12.0).color(if exists {
                            theme::ink()
                        } else {
                            theme::ink_hint()
                        });
                        if ui
                            .add_enabled(exists, egui::Button::new(label).frame(false))
                            .on_disabled_hover_text("The file is no longer there")
                            .clicked()
                        {
                            let path = p.clone();
                            action = Some(Box::new(move |app| open_in_background(app, &path)));
                        }
                    });
                }
            }
        });
    if let Some(f) = action {
        match f(app) {
            // An open still being read keeps the chooser up until it ends.
            Ok(()) if app.proj.opening.is_some() => {}
            Ok(()) => {
                app.proj.chooser.open = false;
                app.proj.chooser.checked = None;
            }
            Err(e) => feedback::toast(Level::Error, e),
        }
    } else if !shown {
        app.proj.chooser.open = false;
    }
}

#[cfg(test)]
mod tests {
    /// #1694: a new project is a database unless a single file is asked
    /// for, and the default project stays the JSON file when one exists.
    #[test]
    fn new_projects_default_to_the_database_form() {
        let today = time::Date::from_calendar_date(2026, time::Month::December, 9).unwrap();
        assert_eq!(
            super::new_project_file("My scan", today, false),
            "2026-12-09-My-scan.wpdb"
        );
        assert_eq!(
            super::new_project_file("My scan", today, true),
            "2026-12-09-My-scan.burp"
        );
        let dir = std::env::temp_dir().join(format!(
            "webprobe-default-project-{}-{:x}",
            std::process::id(),
            webprobe_core::util::now_millis()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            super::default_project_file(&dir),
            dir.join("webprobe-project.wpdb")
        );
        std::fs::write(dir.join("webprobe-project.json"), "{}").unwrap();
        assert_eq!(
            super::default_project_file(&dir),
            dir.join("webprobe-project.json")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Outputs of burp.Zb4p.Zn / Ziqt.Ze from Burp 2026.7.1 (reflection, 2026-12-09).
    #[test]
    fn new_project_files_are_named_as_burp_names_them() {
        let today = time::Date::from_calendar_date(2026, time::Month::December, 9).unwrap();
        for (name, file) in [
            ("My scan", "2026-12-09-My-scan.burp"),
            ("2026-12-09-x", "2026-12-09-x.burp"),
            (
                "a/b\\c:d*e?f\"g<h>i|j",
                "2026-12-09-a-b-c-d-e-f-g-h-i-j.burp",
            ),
            ("  lead trail  ", "2026-12-09--lead-trail-.burp"),
            ("a--b  c", "2026-12-09-a--b-c.burp"),
            ("a /\\ b", "2026-12-09-a----b.burp"),
            ("tab\there", "2026-12-09-tab-here.burp"),
            ("x\u{a0}y", "2026-12-09-x\u{a0}y.burp"),
            ("dots.and,commas;x", "2026-12-09-dots.and,commas;x.burp"),
            ("a.burp", "2026-12-09-a.burp.burp"),
        ] {
            assert_eq!(super::project_file_name(name, today), file, "{name:?}");
        }
    }

    use super::*;
    use crate::{logger, net, project, scan};

    /// Open on a worker thread: the session switches when the file has
    /// been read, a second open meanwhile is refused, and a file that
    /// cannot be read leaves the session as it was.
    #[test]
    fn a_background_open_switches_when_the_file_is_read() {
        let (mut app, dir) = session_with_traffic("bg-open");
        let other = dir.join("other.json");
        let data = project::ProjectData {
            project_id: "the-other-project".into(),
            ..Default::default()
        };
        project::save(&other, &data).unwrap();
        let before = app.proj.path.clone();

        let target = other.display().to_string();
        open_in_background(&mut app, &target).unwrap();
        assert!(open_in_background(&mut app, &target).is_err());
        assert_eq!(
            app.proj.path, before,
            "nothing switches until the read ends"
        );
        let started = std::time::Instant::now();
        while poll_opening(&mut app) {
            assert!(started.elapsed() < std::time::Duration::from_secs(30));
            std::thread::yield_now();
        }
        assert_eq!(app.proj.path, target);
        assert!(app.proj.opening.is_none() && app.shared.history.is_empty());

        let missing = dir.join("missing.json").display().to_string();
        open_in_background(&mut app, &missing).unwrap();
        while poll_opening(&mut app) {
            std::thread::yield_now();
        }
        assert_eq!(app.proj.path, target, "a failed open changes nothing");
    }

    fn session_with_traffic(name: &str) -> (App, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("wp-project-start-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut app = App::new(net::Shared::in_memory());
        app.proj.path = dir.join("original.json").display().to_string();
        app.shared.push_history(net::HistEntry {
            id: 77,
            host: "previous-project.test".into(),
            ..Default::default()
        });
        app.shared.issues.lock().push(scan::ScanIssue {
            id: 78,
            name: "previous finding".into(),
            ..Default::default()
        });
        app.log.logger.push(logger::LogEntry {
            host: "previous-project.test".into(),
            ..Default::default()
        });
        app.shared.repeaters.lock().push(net::RepTab {
            id: 79,
            name: "previous request".into(),
            host: "previous-project.test".into(),
            port: 80,
            https: false,
            request: "GET / HTTP/1.1\r\nHost: previous-project.test\r\n\r\n".into(),
            response: None,
            result_line: String::new(),
            history: Vec::new(),
            hist_pos: 0,
            response_sources: Vec::new(),
            ws: None,
        });
        app.shared.tasks.lock().push(crate::tasks::ScanTask {
            config_name: None,
            id: 80,
            name: "previous scan".into(),
            kind: crate::tasks::TaskKind::Audit(Vec::new()),
            state: crate::tasks::TaskState::Paused,
            done: 0,
            total: Some(0),
            issues_found: 0,
            errors: 0,
            created: 0,
            finished: None,
        });
        app.log.sel = Some(1);
        app.log.seen = 77;
        app.decoder.input = "previous secret".into();
        app.hist.sel = Some(77);
        app.shared
            .scan_cfg
            .locations
            .lock()
            .insert("previous-project.test:80/".into());
        // Tools the project file does not hold.
        app.sequencer.requests.push(net::HistEntry {
            id: 77,
            host: "previous-project.test".into(),
            ..Default::default()
        });
        app.sequencer.samples.push(b"previous-token".to_vec());
        app.ai.input = "explain the previous project's request".into();
        app.ai.messages.lock().push(webprobe_core::ai::ChatMsg {
            role: "user".into(),
            text: "previous conversation".into(),
        });
        (app, dir)
    }

    fn assert_empty_session(app: &App) {
        assert!(
            app.shared.history.snapshot().is_empty(),
            "new project inherited HTTP history"
        );
        assert!(
            app.shared.issues.lock().is_empty(),
            "new project inherited findings"
        );
        assert!(
            app.log.logger.entries.is_empty(),
            "project inherited Logger rows"
        );
        assert!(app.shared.repeaters.lock().is_empty());
        assert!(app.shared.tasks.lock().is_empty());
        assert!(app.log.sel.is_none());
        assert_eq!(app.log.seen, 0);
        assert!(
            app.decoder.input.is_empty(),
            "project inherited editor contents"
        );
        assert!(app.hist.sel.is_none());
        assert!(
            app.sequencer.requests.is_empty() && app.sequencer.samples.is_empty(),
            "project inherited Sequencer requests or tokens"
        );
        assert!(
            app.ai.messages.lock().is_empty() && app.ai.input.is_empty(),
            "project inherited the assistant's conversation"
        );
        assert!(app.search.results.is_empty());
        assert!(
            app.shared.scan_cfg.locations.lock().is_empty(),
            "project inherited the passive audit's location count"
        );
    }

    #[test]
    fn new_disk_project_does_not_inherit_session_data() {
        let (mut app, dir) = session_with_traffic("new-disk");
        let target = dir.join("new.json");
        new_project(&mut app, Some(target.to_str().unwrap())).unwrap();
        assert_empty_session(&app);
        let saved = project::load(&target).unwrap();
        assert!(saved.history.is_empty());
        assert!(saved.issues.is_empty());
        assert!(saved.logger.is_empty());
        assert!(saved.repeaters.is_empty());
        assert!(saved.tasks.scans.is_empty());
        let original = project::load(&dir.join("original.json")).unwrap();
        assert_eq!(
            original.history.len(),
            1,
            "previous session saved before switching"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// #642 review: the project id is saved, kept through Save as, an
    /// older file keeps its path id from its first open, and a new project
    /// gets its own id, never the outgoing project's.
    #[test]
    fn project_ids_follow_the_project_not_the_path() {
        use webprobe_core::ext_calls::project_id;
        let (mut app, dir) = session_with_traffic("project-ids");
        // An older file, saved before ids were.
        let legacy = dir.join("legacy.json");
        let old = project::ProjectData {
            saved_at: 1,
            ..Default::default()
        };
        project::save(&legacy, &old).unwrap();
        assert!(project::load(&legacy).unwrap().project_id.is_empty());
        open(&mut app, legacy.to_str().unwrap()).unwrap();
        let legacy_id = project_id(&app.shared);
        crate::project_io::save_project(&mut app, true).unwrap();
        assert_eq!(
            project::load(&legacy).unwrap().project_id,
            legacy_id,
            "migrated"
        );
        // A new project at another path: its own id, written by its first save.
        let fresh = dir.join("fresh.json");
        new_project(&mut app, Some(fresh.to_str().unwrap())).unwrap();
        let fresh_id = project_id(&app.shared);
        assert_ne!(fresh_id, legacy_id);
        assert_eq!(project::load(&fresh).unwrap().project_id, fresh_id);
        // A temporary project: another id again.
        new_project(&mut app, None).unwrap();
        assert_ne!(project_id(&app.shared), fresh_id);
        // Reopening keeps the saved id.
        open(&mut app, legacy.to_str().unwrap()).unwrap();
        assert_eq!(project_id(&app.shared), legacy_id);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn temporary_project_does_not_inherit_session_data() {
        let (mut app, dir) = session_with_traffic("new-temporary");
        new_project(&mut app, None).unwrap();
        assert_empty_session(&app);
        assert_eq!(app.proj.status, "temporary project");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn opening_empty_project_clears_previous_logger() {
        let (mut app, dir) = session_with_traffic("open-empty");
        let target = dir.join("empty.json");
        project::save(&target, &project::ProjectData::default()).unwrap();
        open(&mut app, target.to_str().unwrap()).unwrap();
        assert_empty_session(&app);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// AR-06: switching project ends what the old session was running
    /// outside the scan queue; a settings-only apply leaves it alone.
    #[test]
    fn switching_project_stops_sequencer_capture_and_discovery() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (mut app, dir) = session_with_traffic("switch-stops");
        let arm = |app: &mut App| {
            let capture = std::sync::Arc::new(AtomicBool::new(false));
            let discovery = std::sync::Arc::new(crate::discovery::Progress::default());
            app.sequencer.live_stop = Some(capture.clone());
            app.eng.discovery.run = Some(discovery.clone());
            app.intr.win.open = true;
            (capture, discovery)
        };
        let (capture, discovery) = arm(&mut app);
        crate::project_io::apply_project(&mut app, &project::ProjectData::default(), false);
        assert!(
            !capture.load(Ordering::SeqCst),
            "settings import: capture runs on"
        );
        assert!(!discovery.stop.load(Ordering::SeqCst));
        assert!(app.intr.win.open);

        let tab = app.shared.repeaters.lock()[0].id;
        let sending = app.shared.rep.begin(tab);
        new_project(&mut app, None).unwrap();
        assert!(!app.shared.rep.is_busy(), "the Repeater send was abandoned");
        assert_ne!(
            app.shared.rep.begin(tab),
            sending + 1,
            "its late response is stale"
        );
        app.shared.rep.cancel();
        assert!(capture.load(Ordering::SeqCst), "live capture was stopped");
        assert!(
            discovery.stop.load(Ordering::SeqCst),
            "discovery was stopped"
        );
        assert!(app.sequencer.live_stop.is_none());
        assert!(!app.intr.win.open && app.intr.x.run.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// AR-06: a scan running when the project is switched is told to stop
    /// and the switch waits for it, so it cannot report into the new one.
    #[test]
    fn switching_project_stops_a_running_scan_and_waits_for_it() {
        use std::sync::atomic::Ordering;
        let (mut app, dir) = session_with_traffic("switch-scan");
        let guard = webprobe_core::scan_run::try_claim(&app.shared.scan).expect("scanner free");
        app.shared.scan.run().stop.store(false, Ordering::SeqCst);
        let shared = app.shared.clone();
        let scan = webprobe_core::util::spawn_named("test-scan", move || {
            // A scan loop: ends when told to stop.
            while !shared.scan.run().stop.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            drop(guard);
        });
        new_project(&mut app, None).unwrap();
        assert!(!app.shared.scan.is_busy(), "the switch waited for the scan");
        scan.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A path `save` cannot write: its parent is a regular file, so the
    /// temporary file cannot be created.
    fn unsaveable_path(dir: &std::path::Path) -> String {
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"not a directory").unwrap();
        blocker.join("original.json").display().to_string()
    }

    #[test]
    fn new_project_aborts_when_current_session_cannot_be_saved() {
        let (mut app, dir) = session_with_traffic("new-abort");
        let target = dir.join("new.json");
        app.proj.path = unsaveable_path(&dir);
        let err = new_project(&mut app, Some(target.to_str().unwrap())).unwrap_err();
        assert!(
            err.contains("could not be saved"),
            "unexpected error: {err}"
        );
        assert!(app.proj.path.ends_with("original.json"));
        assert_eq!(
            app.shared.history.snapshot().len(),
            1,
            "session contents changed after the refused switch"
        );
        assert!(!target.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn open_aborts_when_current_session_cannot_be_saved() {
        let (mut app, dir) = session_with_traffic("open-abort");
        let target = dir.join("empty.json");
        project::save(&target, &project::ProjectData::default()).unwrap();
        app.proj.path = unsaveable_path(&dir);
        let err = open(&mut app, target.to_str().unwrap()).unwrap_err();
        assert!(
            err.contains("could not be saved"),
            "unexpected error: {err}"
        );
        assert!(app.proj.path.ends_with("original.json"));
        assert_eq!(
            app.shared.history.snapshot().len(),
            1,
            "session contents changed after the refused switch"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn new_project_refuses_existing_destination_before_saving() {
        let (mut app, dir) = session_with_traffic("new-exists");
        let target = dir.join("new.json");
        project::save(&target, &project::ProjectData::default()).unwrap();
        let err = new_project(&mut app, Some(target.to_str().unwrap())).unwrap_err();
        assert!(err.contains("already exists"), "unexpected error: {err}");
        // The refusal happens before the leaving-save: the current project
        // file was never written.
        assert!(
            !std::path::Path::new(&app.proj.path).exists(),
            "a refused switch still saved the session"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn new_project_checks_destination_before_attempting_save() {
        let (mut app, dir) = session_with_traffic("new-exists-unsaveable");
        let target = dir.join("new.json");
        project::save(&target, &project::ProjectData::default()).unwrap();
        // The current session cannot be saved, so the refusal proves the
        // destination check runs before the save attempt.
        app.proj.path = unsaveable_path(&dir);
        let err = new_project(&mut app, Some(target.to_str().unwrap())).unwrap_err();
        assert!(err.contains("already exists"), "unexpected error: {err}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn new_project_refuses_the_current_path() {
        let (mut app, dir) = session_with_traffic("new-same");
        let current = app.proj.path.clone();
        let err = new_project(&mut app, Some(&current)).unwrap_err();
        assert!(err.contains("current project"), "unexpected error: {err}");
        assert_eq!(app.shared.history.snapshot().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A file that failed to load keeps its bytes when another project is
    /// opened (the switch saves the session being left).
    #[test]
    fn switching_away_from_a_failed_load_does_not_overwrite_it() {
        let dir =
            std::env::temp_dir().join(format!("wp-project-start-failed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let broken = dir.join("broken.json");
        std::fs::write(&broken, "not a project").unwrap();
        let mut app = App::new(net::Shared::in_memory());
        app.proj.path = broken.display().to_string();
        crate::project_io::restore_project(&mut app, true);
        assert!(app.proj.load_failed, "{}", app.proj.status);
        save_current(&mut app).unwrap();
        assert_eq!(
            std::fs::read_to_string(&broken).unwrap(),
            "not a project",
            "the unreadable file is left as it was"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #1313: a restart (a fresh App restoring the project file the last one
    /// saved) brings back the selected tool tab and each open task's run
    /// state: a paused scan reopens paused, and a scan that was waiting does
    /// not come back paused.
    #[test]
    fn a_restart_opens_on_dashboard_and_restores_paused_tasks() {
        let dir = std::env::temp_dir().join(format!("wp-restart-restore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("p.json");

        // The tasks are listed directly, not enqueued: the runner must not
        // claim one mid-test.
        let mut first = App::new(net::Shared::in_memory());
        first.proj.path = file.display().to_string();
        let task = |id: u64, name: &str, state| crate::tasks::ScanTask {
            config_name: None,
            id,
            name: name.into(),
            kind: crate::tasks::TaskKind::Crawl {
                urls: vec!["http://127.0.0.1:9/".into()],
            },
            state,
            done: 0,
            total: Some(0),
            issues_found: 0,
            errors: 0,
            created: 0,
            finished: None,
        };
        first
            .shared
            .tasks
            .lock()
            .push(task(80, "paused scan", crate::tasks::TaskState::Paused));
        first
            .shared
            .tasks
            .lock()
            .push(task(81, "waiting scan", crate::tasks::TaskState::Queued));
        first.tab = crate::nav::Tab::Repeater;
        crate::project_io::save_project(&mut first, false).unwrap();

        let mut second = App::new(net::Shared::in_memory());
        second.tab = crate::nav::Tab::Proxy;
        second.proj.path = file.display().to_string();
        crate::project_io::restore_project(&mut second, true);
        assert!(!second.proj.load_failed, "{}", second.proj.status);
        // #1313: as in Burp 2026.11.3, a reopened project opens on Dashboard,
        // whatever tab was selected when it was saved.
        assert!(
            second.tab == crate::nav::Tab::Dashboard,
            "a reopened project opens on Dashboard"
        );
        let state_of = |name: &str| {
            second
                .shared
                .tasks
                .lock()
                .iter()
                .find(|t| t.name == name)
                .map(|t| t.state)
        };
        assert_eq!(
            state_of("paused scan"),
            Some(crate::tasks::TaskState::Paused),
            "a paused scan reopens paused"
        );
        // The restore enqueues a waiting scan, so the runner may already
        // have claimed or finished it: every state but Paused proves the
        // pause landed only on the scan that was paused.
        let waiting = state_of("waiting scan");
        assert!(
            waiting.is_some() && waiting != Some(crate::tasks::TaskState::Paused),
            "a waiting scan must not come back paused, got {waiting:?}"
        );
        // Leave no crawl aimed at the dead port running past the test.
        let waiting_id = second
            .shared
            .tasks
            .lock()
            .iter()
            .find(|t| t.name == "waiting scan")
            .map(|t| t.id);
        if let Some(id) = waiting_id {
            crate::tasks::cancel(&second.shared, id);
        }
        let _ = second
            .shared
            .scan
            .wait_idle(Some(std::time::Duration::from_secs(10)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #1313: the desktop app opens every project with task execution
    /// paused, as Burp 2026.11.3 does at every start; a project saved while
    /// paused keeps its live audit switched on, and resuming runs both.
    #[test]
    fn a_project_opened_by_the_desktop_app_starts_paused() {
        use std::sync::atomic::Ordering;
        let dir = std::env::temp_dir().join(format!("wp-open-paused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("p.json");
        let mut first = App::new(net::Shared::in_memory());
        first.proj.path = file.display().to_string();
        crate::tasks::set_task_execution_paused(&first.shared, true);
        crate::project_io::save_project(&mut first, false).unwrap();

        // Headless and tests: opening a project changes nothing.
        let mut plain = App::new(net::Shared::in_memory());
        plain.proj.path = file.display().to_string();
        crate::project_io::restore_project(&mut plain, true);
        assert!(!crate::tasks::engine_paused(&plain.shared));
        assert!(
            plain.shared.scan_cfg.enabled.load(Ordering::SeqCst),
            "saved while paused, the live audit is still on"
        );

        let mut desktop = App::new(net::Shared::in_memory());
        crate::tasks::set_pause_on_open(&desktop.shared, true);
        desktop.proj.path = file.display().to_string();
        crate::project_io::restore_project(&mut desktop, true);
        assert!(crate::tasks::engine_paused(&desktop.shared));
        assert!(!desktop.shared.scan_cfg.enabled.load(Ordering::SeqCst));
        crate::tasks::set_task_execution_paused(&desktop.shared, false);
        assert!(!crate::tasks::engine_paused(&desktop.shared));
        assert!(desktop.shared.scan_cfg.enabled.load(Ordering::SeqCst));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
