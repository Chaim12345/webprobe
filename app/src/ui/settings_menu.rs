//! Burp's menu-bar entries for the settings files and for restarting:
//! "User settings" and "Restart" in the first menu, "Project settings" in
//! the Project menu. Loading, saving and restoring go through the same code
//! as the Settings window.

use std::ffi::OsString;
use std::path::PathBuf;

use eframe::egui::{self, Ui};

use crate::App;
use crate::confirm::{self, Confirm};
use crate::feedback::{Level, toast};
use webprobe_core::project::{ProjectReset, SettingsSection};

/// What a menu entry of this module does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Command {
    RestoreUser,
    LoadUser,
    SaveUser,
    RestoreProject(ProjectReset),
    LoadProject,
    SaveProject,
    Restart,
}

/// "User settings", in Burp's order.
pub(crate) const USER_SETTINGS: &[(&str, Command)] = &[
    ("Restore defaults", Command::RestoreUser),
    ("Load user settings", Command::LoadUser),
    ("Save user settings", Command::SaveUser),
];

/// "Project settings" > "Restore defaults", in Burp's order; `None` is a
/// separator.
pub(crate) const RESTORE_PROJECT: &[Option<(&str, ProjectReset)>] = &[
    Some(("All", ProjectReset::All)),
    None,
    Some(("Target", ProjectReset::Target)),
    Some(("Proxy", ProjectReset::Proxy)),
    Some(("Repeater", ProjectReset::Repeater)),
    Some(("Sequencer", ProjectReset::Sequencer)),
    Some(("Logger", ProjectReset::Logger)),
    Some(("Other project settings", ProjectReset::Other)),
];

/// The rest of "Project settings", below "Restore defaults".
pub(crate) const PROJECT_FILES: &[(&str, Command)] = &[
    ("Load project settings", Command::LoadProject),
    ("Save project settings", Command::SaveProject),
];

const LOAD_USER: &str = "menu_load_user_settings";
const SAVE_USER: &str = "menu_save_user_settings";
const LOAD_PROJECT: &str = "menu_load_project_settings";
const SAVE_PROJECT: &str = "menu_save_project_settings";

fn pending_id() -> egui::Id {
    egui::Id::unique("settings_menu_pending")
}

fn confirm_id() -> egui::Id {
    egui::Id::unique("settings_menu_confirm")
}

/// The entries of the "User settings" submenu.
pub(crate) fn user_settings_menu(ui: &mut Ui) {
    for &(label, command) in USER_SETTINGS {
        if ui.button(label).clicked() {
            choose(ui.ctx(), command);
            ui.close();
        }
    }
}

/// The entries of the "Project settings" submenu.
pub(crate) fn project_settings_menu(ui: &mut Ui) {
    ui.menu_button("Restore defaults", |ui| {
        for entry in RESTORE_PROJECT {
            let Some((label, reset)) = *entry else {
                ui.separator();
                continue;
            };
            if ui.button(label).clicked() {
                choose(ui.ctx(), Command::RestoreProject(reset));
                ui.close();
            }
        }
    });
    for &(label, command) in PROJECT_FILES {
        if ui.button(label).clicked() {
            choose(ui.ctx(), command);
            ui.close();
        }
    }
}

/// Act on a chosen entry: open the file chooser, or ask first. The menu
/// closes with the click, so [`windows`] draws what follows.
pub(crate) fn choose(ctx: &egui::Context, command: Command) {
    let open = |id: &str, name: &str| {
        crate::file_chooser::open_save(ctx, id, crate::save_dir::default_dir(), name);
    };
    match command {
        Command::LoadUser => open(LOAD_USER, ""),
        Command::SaveUser => open(SAVE_USER, "webprobe-user-options.json"),
        Command::LoadProject => open(LOAD_PROJECT, ""),
        Command::SaveProject => open(SAVE_PROJECT, "webprobe-options.json"),
        Command::RestoreUser | Command::RestoreProject(_) | Command::Restart => {
            ctx.data_mut(|d| d.insert_temp(pending_id(), command));
            confirm::open(ctx, confirm_id());
        }
    }
}

/// What the confirmation of `command` says.
fn question(command: Command, saves_on_exit: bool) -> Confirm {
    let (title, question, detail, action) = match command {
        Command::Restart => (
            "Restart",
            "Restart WebProbe?".to_string(),
            if saves_on_exit {
                "The project is saved, then WebProbe starts again."
            } else {
                "This session is not saved on exit: unsaved work is lost."
            },
            "Restart",
        ),
        Command::RestoreProject(reset) => (
            "Restore defaults",
            match reset {
                ProjectReset::All => "Put every project setting back to its default?".to_string(),
                ProjectReset::Other => {
                    "Put the other project settings back to their defaults?".to_string()
                }
                tool => {
                    let name = RESTORE_PROJECT
                        .iter()
                        .flatten()
                        .find(|(_, r)| *r == tool)
                        .map_or("tool", |&(label, _)| label);
                    format!("Put the {name} project settings back to their defaults?")
                }
            },
            "History, issues and user settings are kept.",
            "Restore",
        ),
        _ => (
            "Restore defaults",
            "Put the user settings back to their defaults?".to_string(),
            "Appearance, hotkeys and REST API settings are reset. The project is kept.",
            "Restore",
        ),
    };
    Confirm {
        title: title.to_string(),
        question,
        detail: detail.to_string(),
        action: action.to_string(),
    }
}

/// The confirmations and file choosers behind the menu entries. Drawn every
/// frame, on any tab.
pub(crate) fn windows(app: &mut App, ctx: &egui::Context) {
    if let Some(command) = ctx.data(|d| d.get_temp::<Command>(pending_id())) {
        let saves = crate::saves_on_exit(app);
        if confirm::show(ctx, confirm_id(), || question(command, saves)) {
            match command {
                Command::Restart => restart(app, ctx),
                Command::RestoreProject(reset) => report(restore_project(app, reset)),
                Command::RestoreUser => report(restore_user(app)),
                _ => {}
            }
        }
    }
    if let Some(path) = picked(crate::file_chooser::show_open(ctx, LOAD_USER)) {
        crate::tools::load_user_options(app, &path.display().to_string());
    }
    if let Some(path) = picked(crate::file_chooser::show_save(ctx, SAVE_USER)) {
        crate::save_dir::remember(&path);
        crate::tools::save_user_options(app, &path.display().to_string());
    }
    if let Some(path) = picked(crate::file_chooser::show_open(ctx, LOAD_PROJECT)) {
        crate::tools::load_project_options(app, &path.display().to_string());
    }
    if let Some(path) = picked(crate::file_chooser::show_save(ctx, SAVE_PROJECT)) {
        crate::save_dir::remember(&path);
        crate::tools::save_project_options(app, &path.display().to_string());
    }
}

fn picked(choice: crate::file_chooser::SaveChoice) -> Option<PathBuf> {
    match choice {
        crate::file_chooser::SaveChoice::Picked(path) => Some(path),
        _ => None,
    }
}

/// Say how a restore went; `Ok` counts the client keys it had to keep.
fn report(result: Result<usize, String>) {
    match result {
        Ok(kept) => {
            if kept > 0 {
                toast(
                    Level::Warn,
                    webprobe_core::util::plurals(format!(
                        "Restore defaults kept {kept} client certificate private key(s): they have no file to come back from."
                    )),
                );
            }
            toast(Level::Success, "Settings restored to their defaults");
        }
        Err(e) => toast(Level::Error, format!("Could not restore defaults: {e}")),
    }
}

/// Put one tool's project settings (or all of them) back to their defaults.
fn restore_project(app: &mut App, reset: ProjectReset) -> Result<usize, String> {
    let kept = crate::project_io::reset_keeping_client_keys(app, |app| {
        let current = crate::settings_dialog::snapshot(app)?;
        let data = webprobe_core::project::with_project_reset(&current, reset);
        crate::settings_dialog::install(app, &data)
    })?;
    // What a settings install leaves as it is lives in the running app.
    if reset.covers(ProjectReset::Target) {
        app.target.site_filter = Default::default();
        app.target.map_cache_len = usize::MAX;
    }
    if reset.covers(ProjectReset::Proxy) {
        app.hist.filter = Default::default();
        app.hist.cache.invalidate();
        app.rops.ws_filter = Default::default();
    }
    if reset.covers(ProjectReset::Repeater) {
        app.rops.apply_options(&Default::default());
    }
    if reset.covers(ProjectReset::Sequencer) {
        let defaults = webprobe_core::burp_config::SequencerOptions::default();
        app.sequencer.settings = defaults.settings;
        app.sequencer.ignore_abnormal = defaults.ignore_abnormal_length_tokens;
    }
    if reset.covers(ProjectReset::Logger) {
        let defaults = crate::logger::Logger::default();
        app.log.filter = Default::default();
        let mut log = app.log.store.lock();
        log.on = true;
        log.logger.memory_limit = defaults.memory_limit;
        log.logger.request_cap = defaults.request_cap;
        log.logger.response_cap = defaults.response_cap;
        log.logger.capture = defaults.capture;
        log.rules = Default::default();
        log.logger.revision = log.logger.revision.wrapping_add(1);
    }
    if reset.covers(ProjectReset::Other) {
        // A settings install only takes a Collaborator server that is named.
        let fresh = webprobe_core::collaborator::CollaboratorState::new();
        let mut collab = app.collab_state.lock();
        collab.remote_choice = fresh.remote_choice.clone();
        collab.set_poll_secs(fresh.poll_secs());
        collab.set_retention_secs(fresh.retention_secs());
    }
    Ok(kept)
}

/// Put the user's own settings back to their defaults: appearance,
/// interface customizations, hotkeys and the REST API.
fn restore_user(app: &mut App) -> Result<usize, String> {
    let kept = crate::project_io::reset_keeping_client_keys(app, |app| {
        let current = crate::settings_dialog::snapshot(app)?;
        let data =
            webprobe_core::project::with_section_defaults(&current, SettingsSection::Appearance);
        crate::settings_dialog::install(app, &data)
    })?;
    crate::ui_prefs::update(|prefs| {
        // Where the last file went is not a setting.
        let last_save_dir = prefs.last_save_dir.take();
        *prefs = crate::ui_prefs::UiPrefs {
            last_save_dir,
            ..crate::ui_prefs::new_installation()
        };
    });
    app.shell.shortcuts = crate::shortcuts::Shortcuts::with_defaults();
    app.shell.shortcuts.save()?;
    *webprobe_core::burp_config::api_state(&app.shared)
        .config
        .lock() = Default::default();
    Ok(kept)
}

/// The arguments for the next instance: this one's, with the project that
/// is open now as `--project-file`, so the restart brings it back even
/// after a switch of project. `None` (a temporary project, or none chosen
/// yet) keeps the arguments as they are.
pub(crate) fn restart_args(
    args: impl IntoIterator<Item = OsString>,
    project: Option<&str>,
) -> Vec<OsString> {
    let mut args = args.into_iter();
    let Some(project) = project else {
        return args.collect();
    };
    let mut out = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--project-file" {
            args.next();
        } else if !arg.to_string_lossy().starts_with("--project-file=") {
            out.push(arg);
        }
    }
    out.push("--project-file".into());
    out.push(project.into());
    out
}

/// Close this instance; `App::on_exit` starts the next one once the project
/// is saved.
fn restart(app: &mut App, ctx: &egui::Context) {
    let project = (!app.proj.chooser.open
        && app.proj.team.is_none()
        && !crate::ui::title_bar::is_temporary_path(&app.proj.path))
    .then_some(app.proj.path.as_str());
    let args = restart_args(std::env::args_os().skip(1), project);
    app.shell.restart = Some(args);
    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
}

/// Start this executable again with `args`.
pub(crate) fn start_again(args: &[OsString]) -> std::io::Result<()> {
    let mut cmd = webprobe_core::program::command(std::env::current_exe()?);
    webprobe_core::child_env::restore(&mut cmd);
    cmd.args(args).spawn().map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_settings_menus_hold_burps_entries_in_burps_order() {
        let labels = |t: &[(&'static str, Command)]| t.iter().map(|e| e.0).collect::<Vec<_>>();
        assert_eq!(
            labels(USER_SETTINGS),
            [
                "Restore defaults",
                "Load user settings",
                "Save user settings"
            ]
        );
        assert_eq!(
            RESTORE_PROJECT
                .iter()
                .map(|e| e.map_or("----", |e| e.0))
                .collect::<Vec<_>>(),
            [
                "All",
                "----",
                "Target",
                "Proxy",
                "Repeater",
                "Sequencer",
                "Logger",
                "Other project settings"
            ]
        );
        assert_eq!(
            labels(PROJECT_FILES),
            ["Load project settings", "Save project settings"]
        );
    }

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn a_restart_keeps_the_arguments_and_names_the_open_project() {
        let args = ["--project-file", "old.json", "--unpause-spider-and-scanner"];
        assert_eq!(restart_args(os(&args), None), os(&args));
        assert_eq!(
            restart_args(os(&args), Some("new.json")),
            os(&["--unpause-spider-and-scanner", "--project-file", "new.json"])
        );
        assert_eq!(
            restart_args(os(&["--project-file=old.json"]), Some("new.json")),
            os(&["--project-file", "new.json"])
        );
        assert_eq!(
            restart_args(os(&[]), Some("a b.json")),
            os(&["--project-file", "a b.json"])
        );
    }

    #[test]
    fn restoring_one_tools_defaults_leaves_the_other_tools_alone() {
        let mut app = App::new(crate::net::Shared::in_memory());
        app.shared.scope.lock().add_origin(true, "h.test", 443);
        app.sequencer.ignore_abnormal = false;

        restore_project(&mut app, ProjectReset::Sequencer).unwrap();
        assert!(app.sequencer.ignore_abnormal);
        assert!(app.shared.scope.lock().has_includes());

        app.sequencer.ignore_abnormal = false;
        restore_project(&mut app, ProjectReset::Target).unwrap();
        assert!(!app.shared.scope.lock().has_includes());
        assert!(!app.sequencer.ignore_abnormal);
    }
}
