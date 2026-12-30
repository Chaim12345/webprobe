// The Settings dialog (Burp's Settings window): a search box, All / User /
// Project filter pills, a category tree and the selected page.
//
// The tree follows Burp's: Tools (Proxy, Intruder, Repeater, Sequencer,
// Comparer), Project (Scope, Collaborator, Tasks), Sessions, Network, User
// interface, Suite, Extensions, Configuration library. Every page is marked
// as a user setting (kept with the installation) or a project setting (kept
// in the project file), which is what the pills filter on.

use crate::dialog::WindowExt as _;
use eframe::egui::{self, RichText, Ui};

use crate::App;
use crate::nav::SettingsPane;
use crate::theme;
use std::sync::atomic::Ordering;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    User,
    Project,
}

pub struct PageDef {
    pub group: &'static str,
    pub label: &'static str,
    pub pane: SettingsPane,
    pub kind: Kind,
    /// Words the search box matches besides the label and group.
    pub keywords: &'static str,
}

pub const PAGES: &[PageDef] = &[
    PageDef {
        group: "Tools",
        label: "Proxy",
        pane: SettingsPane::Proxy,
        kind: Kind::Project,
        keywords: "listeners interception intercept websockets match replace tls pass through certificate ca http/1 keep-alive history logging startup connection header",
    },
    PageDef {
        group: "Tools",
        label: "Intruder",
        pane: SettingsPane::Intruder,
        kind: Kind::User,
        keywords: "resource pool concurrent requests delay retries grep match extract payloads attack closing result windows history side panel placement new tab",
    },
    PageDef {
        group: "Tools",
        label: "Repeater",
        pane: SettingsPane::Repeater,
        kind: Kind::User,
        keywords: "content-length follow redirections cookies connection reuse tab group view protocol",
    },
    PageDef {
        group: "Tools",
        label: "Sequencer",
        pane: SettingsPane::Sequencer,
        kind: Kind::Project,
        keywords: "token handling live capture abnormal length threads throttle",
    },
    PageDef {
        group: "Tools",
        label: "Comparer",
        pane: SettingsPane::Comparer,
        kind: Kind::User,
        keywords: "compare words bytes diff sync views",
    },
    PageDef {
        group: "Tools",
        label: "Embedded browser",
        pane: SettingsPane::Browser,
        kind: Kind::User,
        keywords: "chromium sandbox gpu profile data folder logging",
    },
    PageDef {
        group: "Project",
        label: "Scope",
        pane: SettingsPane::Scope,
        kind: Kind::Project,
        keywords: "target scope include exclude url",
    },
    PageDef {
        group: "Project",
        label: "Collaborator",
        pane: SettingsPane::Collaborator,
        kind: Kind::Project,
        keywords: "collaborator server polling dns http smtp interactsh out-of-band health check",
    },
    PageDef {
        group: "Project",
        label: "Tasks",
        pane: SettingsPane::Tasks,
        kind: Kind::Project,
        keywords: "scan speed accuracy live passive audit crawl scanner concurrency resource pool delay throttle back-off backoff 429 503 auto-start pause CVE List known vulnerabilities software versions offline licence",
    },
    PageDef {
        group: "Project",
        label: "Logging",
        pane: SettingsPane::Logging,
        kind: Kind::Project,
        keywords: "logging log requests responses file traffic",
    },
    PageDef {
        group: "Project",
        label: "Automatic backup",
        pane: SettingsPane::Backup,
        kind: Kind::User,
        keywords: "backup copy every minutes in-scope delete shutdown",
    },
    PageDef {
        group: "Sessions",
        label: "Sessions",
        pane: SettingsPane::Sessions,
        kind: Kind::Project,
        keywords: "session handling rules cookie jar macros login",
    },
    PageDef {
        group: "Network",
        label: "Connections",
        pane: SettingsPane::Network,
        kind: Kind::Project,
        keywords: "upstream proxy socks platform authentication timeouts",
    },
    PageDef {
        group: "Network",
        label: "DNS",
        pane: SettingsPane::Dns,
        kind: Kind::Project,
        keywords: "hostname resolution overrides ipv4 ipv6 prefer clear cache",
    },
    PageDef {
        group: "Network",
        label: "TLS",
        pane: SettingsPane::Tls,
        kind: Kind::Project,
        keywords: "negotiation protocols ciphers verify trust custom ca server client certificate certificates mtls mutual pem",
    },
    PageDef {
        group: "Network",
        label: "HTTP",
        pane: SettingsPane::Http,
        kind: Kind::Project,
        keywords: "redirections redirect refresh streaming responses http/2 http/3",
    },
    PageDef {
        group: "User interface",
        label: "Appearance",
        pane: SettingsPane::Appearance,
        kind: Kind::User,
        keywords: "display theme dark light font size density",
    },
    PageDef {
        group: "User interface",
        label: "Message editor",
        pane: SettingsPane::MessageEditor,
        kind: Kind::User,
        keywords: "highlight syntax pretty print character set charset search scroll hide headers font",
    },
    PageDef {
        group: "User interface",
        label: "Side panel",
        pane: SettingsPane::SidePanel,
        kind: Kind::User,
        keywords: "inspector widgets collapsed layout",
    },
    PageDef {
        group: "User interface",
        label: "Hotkeys",
        pane: SettingsPane::Hotkeys,
        kind: Kind::User,
        keywords: "keyboard shortcuts keys",
    },
    PageDef {
        group: "Suite",
        label: "Project file",
        pane: SettingsPane::Suite,
        kind: Kind::User,
        keywords: "save restore load autosave",
    },
    PageDef {
        group: "Suite",
        label: "Startup behavior",
        pane: SettingsPane::Startup,
        kind: Kind::User,
        keywords: "startup pause automated tasks trust unrecognized untrusted project files",
    },
    PageDef {
        group: "Suite",
        label: "Shutdown behavior",
        pane: SettingsPane::Shutdown,
        kind: Kind::User,
        keywords: "shutdown closing confirm exit",
    },
    PageDef {
        group: "Suite",
        label: "Temporary files location",
        pane: SettingsPane::TempFiles,
        kind: Kind::User,
        keywords: "temporary files directory folder",
    },
    PageDef {
        group: "Suite",
        label: "Performance",
        pane: SettingsPane::Performance,
        kind: Kind::User,
        keywords: "performance log speed memory frames slow",
    },
    PageDef {
        group: "Suite",
        label: "REST API",
        pane: SettingsPane::RestApi,
        kind: Kind::User,
        keywords: "api service url port api keys running",
    },
    PageDef {
        group: "Extensions",
        label: "Extensions",
        pane: SettingsPane::Extensions,
        kind: Kind::User,
        keywords: "extensions bapp java montoya load",
    },
    PageDef {
        group: "Configuration library",
        label: "Configuration library",
        pane: SettingsPane::ConfigurationLibrary,
        kind: Kind::User,
        keywords: "saved configurations import export",
    },
];

impl PageDef {
    /// Whether `q` (lower case) is one of the words that name this page.
    fn is_about(&self, q: &str) -> bool {
        self.label.to_lowercase().contains(q)
            || self.group.to_lowercase().contains(q)
            || self.keywords.contains(q)
    }

    /// Whether a control on this page has `q` (lower case) in its name.
    fn has_control(&self, q: &str) -> bool {
        (crate::settings_names::control_names(self.pane).iter())
            .any(|name| name.to_lowercase().contains(q))
    }
}

/// The page a search opens: the first that is about it, else the first with
/// a control of that name.
fn page_to_open(pages: &[&'static PageDef], query: &str) -> Option<&'static PageDef> {
    let q = query.trim().to_lowercase();
    let about = pages.iter().find(|p| p.is_about(&q));
    about.or(pages.first()).copied()
}

/// Pill selection: 0 = All, 1 = User, 2 = Project.
pub fn visible_pages(query: &str, pill: u8) -> Vec<&'static PageDef> {
    let q = query.trim().to_lowercase();
    PAGES
        .iter()
        .filter(|p| match pill {
            1 => p.kind == Kind::User,
            2 => p.kind == Kind::Project,
            _ => true,
        })
        .filter(|p| q.is_empty() || p.is_about(&q) || p.has_control(&q))
        .collect()
}

fn page(app: &mut App, ui: &mut Ui, pane: SettingsPane) {
    let note = |ui: &mut Ui, text: &str| {
        ui.label(RichText::new(text).size(12.5).color(theme::ink_dim()));
    };
    let title = |ui: &mut Ui, text: &str| {
        ui.label(RichText::new(text).strong().size(15.0).color(theme::ink()));
        ui.add_space(4.0);
    };
    // Per-page "Restore defaults" (classic Burp's section gear).
    let section = match pane {
        SettingsPane::Appearance => Some(crate::project::SettingsSection::Appearance),
        SettingsPane::Proxy => Some(crate::project::SettingsSection::Proxy),
        SettingsPane::Sessions => Some(crate::project::SettingsSection::Sessions),
        SettingsPane::Scope => Some(crate::project::SettingsSection::Scope),
        SettingsPane::Collaborator => Some(crate::project::SettingsSection::Collaborator),
        SettingsPane::Tasks => Some(crate::project::SettingsSection::Tasks),
        SettingsPane::Network | SettingsPane::Dns | SettingsPane::Tls => {
            Some(crate::project::SettingsSection::Network)
        }
        _ => None,
    };
    if let Some(section) = section {
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // Asked first (#1700): one click must not undo a page of
                // settings.
                let confirm_id = egui::Id::unique("confirm_restore_page_defaults");
                if ui
                    .small_button("Restore defaults")
                    .on_hover_text("Put the settings on this page back to their defaults")
                    .clicked()
                {
                    crate::confirm::open(ui.ctx(), confirm_id);
                }
                if crate::confirm::show(ui.ctx(), confirm_id, || crate::confirm::Confirm {
                    title: "Restore defaults".to_string(),
                    question: "Put the settings on this page back to their defaults?".to_string(),
                    detail: "The settings on the other pages stay as they are.".to_string(),
                    action: "Restore".to_string(),
                }) {
                    // #698 c: never drop an unrecoverable key silently.
                    match crate::project_io::reset_keeping_client_keys(app, |app| {
                        snapshot(app).and_then(|current| {
                            install(
                                app,
                                &crate::project::with_section_defaults(&current, section),
                            )
                        })
                    }) {
                        Ok(n) => {
                            if n > 0 {
                                crate::feedback::toast(
                                    crate::feedback::Level::Warn,
                                    webprobe_core::util::plurals(format!("Restore defaults kept {n} client certificate private key(s): they have no file to come back from.")),
                                );
                            }
                            crate::feedback::toast(
                                crate::feedback::Level::Success,
                                "Settings on this page restored to their defaults",
                            )
                        }
                        Err(e) => crate::feedback::toast(
                            crate::feedback::Level::Error,
                            format!("Could not restore defaults: {e}"),
                        ),
                    }
                }
            });
        });
    }
    restore_all_confirmation(app, ui.ctx());
    match pane {
        SettingsPane::Appearance => crate::tools::appearance_options(ui),
        SettingsPane::Hotkeys => crate::shortcuts::settings_panel(app, ui),
        SettingsPane::Proxy => proxy_options(app, ui),
        SettingsPane::Sessions => crate::sessions_ui::sessions(app, ui),
        SettingsPane::Intruder => {
            title(ui, "Intruder");
            crate::tool_pages::intruder_settings(ui);
            note(
                ui,
                "Defaults for new attacks. They apply to the next attack you start.",
            );
            ui.add_space(6.0);
            crate::intruder_history::settings_panel(ui, &mut app.dash.attacks.close);
            ui.add_space(8.0);
            crate::intruder_ui::resource_pool_panel(ui, &app.shared, &mut app.intr.x);
            ui.add_space(8.0);
            predefined_lists_panel(ui, &mut app.intr.x.settings.custom_lists_dir);
            ui.add_space(8.0);
            crate::conversion_tags_ui::switch(
                app,
                ui,
                webprobe_core::conversion_tags::TagTool::Intruder,
            );
            crate::intruder_ui::settings_panel(ui, &mut app.intr.x);
        }
        SettingsPane::Repeater => {
            title(ui, "Repeater");
            ui.checkbox(&mut app.repeater.update_cl, "Update Content-Length");
            ui.checkbox(
                &mut app.rops.unpack_responses,
                "Unpack compressed responses",
            );
            crate::tool_pages::repeater_settings(app, ui);
        }
        SettingsPane::Sequencer => {
            title(ui, "Sequencer");
            note(ui, "Token handling for live capture and manual load.");
            crate::tool_pages::sequencer_live_capture(app, ui);
        }
        SettingsPane::Comparer => {
            title(ui, "Comparer");
            note(
                ui,
                "Choose Words, Bytes or Characters when you compare two items.",
            );
            crate::tool_pages::comparer_settings(ui);
        }
        SettingsPane::Browser => {
            title(ui, "Embedded browser");
            crate::tool_pages::browser_settings(app, ui);
        }
        SettingsPane::Scope => {
            title(ui, "Target scope");
            crate::tools::scope_editor(app, ui);
        }
        SettingsPane::Collaborator => {
            title(ui, "Collaborator");
            let shared = &app.shared;
            let mut state = app.collab_state.lock();
            crate::collaborator_ui::settings_panel(&mut state, ui, shared);
        }
        SettingsPane::Tasks => {
            title(ui, "Tasks");
            note(ui, "Settings used by scans and by the live passive audit.");
            use std::sync::atomic::Ordering;
            let mut live = app.shared.scan_cfg.enabled.load(Ordering::SeqCst);
            if ui
                .checkbox(&mut live, "Live passive audit of proxied traffic")
                .changed()
            {
                app.shared.scan_cfg.enabled.store(live, Ordering::SeqCst);
            }
            for (label, atom, names) in [
                (
                    "Audit speed",
                    &app.shared.scan_cfg.speed,
                    ["Fast", "Normal", "Thorough"],
                ),
                (
                    "Audit accuracy",
                    &app.shared.scan_cfg.accuracy,
                    [
                        "Minimize false negatives",
                        "Normal",
                        "Minimize false positives",
                    ],
                ),
            ] {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{label}:"))
                            .size(12.5)
                            .color(theme::ink_dim()),
                    );
                    let mut v = atom.load(Ordering::SeqCst).min(2);
                    for (i, name) in names.iter().enumerate() {
                        if ui.radio_value(&mut v, i as u8, *name).changed() {
                            atom.store(v, Ordering::SeqCst);
                        }
                    }
                });
            }
            crate::scan_config_ui::extra_checks(ui, &app.shared);
            crate::tool_pages::new_task_auto_start(app, ui);
            ui.add_space(10.0);
            crate::pool_ui::settings_section(app, ui);
            resource_pool(app, ui);
            ui.add_space(10.0);
            crate::cve_list_ui::section(app, ui);
            ui.add_space(10.0);
            scan_configuration(app, ui);
        }
        SettingsPane::Logging => {
            title(ui, "Logging");
            crate::tools::traffic_logging(app, ui);
        }
        SettingsPane::Network => {
            title(ui, "Connections");
            crate::tools::upstream_options(app, ui);
            ui.add_space(14.0);
            crate::tools::connection_timeouts(ui);
            ui.add_space(10.0);
            crate::tools::platform_authentication(app, ui);
        }
        SettingsPane::Dns => crate::settings_pages::dns_page(ui),
        SettingsPane::Tls => crate::settings_pages::tls_page(app, ui),
        SettingsPane::Http => crate::settings_pages::http_page(app, ui),
        SettingsPane::MessageEditor => crate::settings_pages::message_editor_page(ui),
        SettingsPane::SidePanel => crate::settings_pages::side_panel_page(app, ui),
        SettingsPane::Startup => crate::settings_pages::startup_page(app, ui),
        SettingsPane::Shutdown => crate::settings_pages::shutdown_page(app, ui),
        SettingsPane::TempFiles => crate::settings_pages::temp_files_page(app, ui),
        SettingsPane::Performance => crate::settings_pages::performance_page(app, ui),
        SettingsPane::Backup => crate::settings_pages::backup_page(app, ui),
        SettingsPane::RestApi => crate::settings_pages::rest_api_page(app, ui),
        SettingsPane::Suite => {
            title(ui, "Project file");
            note(
                ui,
                "The project is saved automatically every minute and on exit. Save it elsewhere or restore a saved file here.",
            );
            ui.add_space(4.0);
            crate::project_start::project_file_box(app, ui);
            crate::project_io::project_controls(app, ui);
            crate::held_back_ui::controls(app, ui);
        }
        SettingsPane::Extensions => crate::extensions_ui::extensions(app, ui),
        SettingsPane::ConfigurationLibrary => {
            title(ui, "Configuration library");
            crate::scan_library_ui::library_page(app, ui);
        }
    }
}

/// The project as data, built in memory by the same code that saves it.
pub(crate) fn snapshot(app: &mut App) -> Result<crate::project::ProjectData, String> {
    Ok(crate::project_io::project_snapshot(app))
}

/// Apply the settings in `data` to the running app through the same code that
/// loads a project. Recorded traffic, issues, Repeater tabs and scan tasks
/// are left alone, so nothing that arrived meanwhile is lost.
pub(crate) fn install(app: &mut App, data: &crate::project::ProjectData) -> Result<(), String> {
    crate::project_io::apply_project(app, data, false);
    Ok(())
}

/// Intruder > "Configure predefined payload lists": a directory of the
/// user's own `*.pay` lists, shown in "Add from list" after the built-in
/// ones; one with a built-in list's name takes its place.
/// Choosing one of its files selects the file's directory.
fn predefined_lists_panel(ui: &mut Ui, dir: &mut String) {
    ui.label(
        RichText::new("Predefined payload lists")
            .strong()
            .size(13.0)
            .color(theme::ink()),
    );
    ui.label(
        RichText::new("A directory of your own .pay files (one payload per line). Its lists appear in \"Add from list\" after the built-in ones; a list with a built-in list's name replaces it.")
            .size(12.5)
            .color(theme::ink_dim()),
    );
    // Burp's "Payload list location": no directory means the built-in
    // lists alone. The choice of a custom directory is held until one is
    // entered.
    let id = egui::Id::unique("intruder_custom_lists_chosen");
    let mut custom = !dir.trim().is_empty() || ui.data(|d| d.get_temp(id)).unwrap_or(false);
    ui.radio_value(&mut custom, false, "Use built-in lists");
    ui.radio_value(&mut custom, true, "Load custom lists from directory:");
    ui.data_mut(|d| d.insert_temp(id, custom));
    if !custom {
        dir.clear();
    }
    ui.add_enabled_ui(custom, |ui| {
        let resp = crate::file_chooser::path_field(
            ui,
            "intruder_custom_lists",
            dir,
            "directory of .pay lists",
            420.0,
            crate::file_chooser::Mode::Open,
        );
        if resp.changed() {
            *dir = lists_dir_of(dir);
        }
    });
    let found = webprobe_core::paths::payload_list_names(std::path::Path::new(dir.trim()));
    if !dir.trim().is_empty() {
        ui.label(
            RichText::new(webprobe_core::util::plurals(format!(
                "{} list(s) found",
                found.len()
            )))
            .size(12.5)
            .color(theme::ink_dim()),
        );
    }
}

/// The directory a chosen path names: itself, or a chosen file's folder.
pub(crate) fn lists_dir_of(path: &str) -> String {
    let p = std::path::Path::new(path.trim());
    if p.is_file() {
        p.parent()
            .map(|d| d.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        path.trim().to_string()
    }
}

fn manage_menu(app: &mut App, ui: &mut Ui) {
    use crate::feedback::{Level, toast};
    let path_id = egui::Id::unique("settings_file_path");
    let mut path: String = ui
        .data_mut(|d| d.get_temp(path_id))
        .unwrap_or_else(|| "webprobe-settings.json".to_string());
    ui.set_min_width(320.0);
    ui.label(
        RichText::new("Settings file")
            .size(12.0)
            .color(theme::ink_faint()),
    );
    crate::file_chooser::path_field(
        ui,
        "settings_file",
        &mut path,
        "settings .json",
        330.0,
        crate::file_chooser::Mode::Any,
    );
    let existing = crate::file_chooser::names_a_file(ui, "settings_file", &path);
    if ui.button("Save settings").clicked() {
        match snapshot(app).and_then(|d| {
            crate::project::save(
                std::path::Path::new(path.trim()),
                &crate::project::settings_only(&d),
            )
            .map_err(|e| e.to_string())
        }) {
            Ok(()) => toast(Level::Success, format!("Settings saved to {}", path.trim())),
            Err(e) => toast(Level::Error, format!("Could not save settings: {e}")),
        }
        ui.close();
    }
    if ui
        .add_enabled(existing, egui::Button::new("Load settings"))
        .on_disabled_hover_text("Load needs an existing settings file")
        .clicked()
    {
        // It may be a whole project.
        let file = path.trim().to_string();
        (app.shell.settings_load).start(&app.shared, "settings-load", move || {
            let read = crate::project::load(std::path::Path::new(&file));
            (file, read.map(Box::new).map_err(|e| e.to_string()))
        });
        ui.close();
    }
    ui.separator();
    if ui.button("Restore defaults").clicked() {
        crate::confirm::open(ui.ctx(), restore_all_id());
        ui.close();
    }
    ui.data_mut(|d| d.insert_temp(path_id, path));
}

/// A settings file as read by a worker: its path and what it holds.
pub(crate) type SettingsRead = (String, Result<Box<crate::project::ProjectData>, String>);

/// Put in the settings file that "Load settings" had read (every frame).
pub(crate) fn poll_load(app: &mut App) {
    use crate::feedback::{Level, toast};
    let Some((path, read)) = app.shell.settings_load.take() else {
        return;
    };
    let result = read.and_then(|settings| {
        let current = snapshot(app)?;
        // Installing settings resets traffic logging, as opening a
        // project does; what this session set stays in force.
        let logging = webprobe_core::traffic_log::settings(&app.shared);
        let installed = install(app, &crate::project::apply_settings(&current, &settings));
        webprobe_core::traffic_log::set(&app.shared, logging);
        installed
    });
    match result {
        Ok(()) => toast(Level::Success, format!("Settings loaded from {path}")),
        Err(e) => toast(Level::Error, format!("Could not load settings: {e}")),
    }
}

fn restore_all_id() -> egui::Id {
    egui::Id::unique("confirm_restore_all_defaults")
}

/// The question behind Manage settings > Restore defaults (#1700), asked
/// from the dialog itself: the menu that opened it has closed by then.
fn restore_all_confirmation(app: &mut App, ctx: &egui::Context) {
    use crate::feedback::{Level, toast};
    if crate::confirm::show(ctx, restore_all_id(), || crate::confirm::Confirm {
        title: "Restore defaults".to_string(),
        question: "Put every setting back to its default?".to_string(),
        detail: "Project and user settings on all pages are reset. History and issues are kept."
            .to_string(),
        action: "Restore".to_string(),
    }) {
        match crate::project_io::reset_keeping_client_keys(app, |app| {
            snapshot(app)
                .and_then(|current| install(app, &crate::project::with_default_settings(&current)))
        }) {
            Ok(n) => {
                if n > 0 {
                    toast(
                        Level::Warn,
                        webprobe_core::util::plurals(format!(
                            "Restore defaults kept {n} client certificate private key(s): they have no file to come back from."
                        )),
                    );
                }
                // The tools' user settings are not in the project.
                if crate::ui_prefs::with(|p| p.tools != Default::default()) {
                    crate::ui_prefs::update(|p| p.tools = Default::default());
                }
                toast(Level::Success, "Settings restored to their defaults")
            }
            Err(e) => toast(Level::Error, format!("Could not restore defaults: {e}")),
        }
    }
}

/// Burp's scan configuration: insertion point types and the audit checks.
fn scan_configuration(app: &mut App, ui: &mut Ui) {
    let mut config = webprobe_core::scan_config::shared_config(&app.shared)
        .lock()
        .clone();
    let before = config.clone();
    crate::scan_config_ui::scan_config_editor(ui, &mut config, "settings");
    if config != before {
        *webprobe_core::scan_config::shared_config(&app.shared).lock() = config;
    }
}

/// Where the dialog keeps its search text and scope pill between frames.
pub(crate) fn state_id() -> egui::Id {
    egui::Id::unique("settings_dialog_state")
}

/// The search and page the Settings page last scrolled to.
fn sought_id() -> egui::Id {
    egui::Id::unique("settings_dialog_sought")
}

/// Where text containing `needle` (lower case) was painted on `layer`
/// since paint entry `start`, top to bottom.
fn text_hits(
    ctx: &egui::Context,
    layer: egui::LayerId,
    start: usize,
    needle: &str,
) -> Vec<egui::Rect> {
    fn walk(shape: &egui::Shape, needle: &str, out: &mut Vec<egui::Rect>) {
        match shape {
            egui::Shape::Text(t) if t.galley.text().to_lowercase().contains(needle) => {
                out.push(t.visual_bounding_rect());
            }
            egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, needle, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    ctx.graphics(|g| {
        if let Some(list) = g.get(layer) {
            for c in list.all_entries().skip(start) {
                walk(&c.shape, needle, &mut out);
            }
        }
    });
    out.sort_by(|a, b| a.top().total_cmp(&b.top()));
    out
}

/// QA hook: `WEBPROBE_SETTINGS_SEARCH=<text>` is the search text of the
/// first Settings window of the run (used by the screenshot checks, with
/// `WEBPROBE_SETTINGS`).
fn qa_search() -> (String, u8) {
    static TAKEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if TAKEN.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return Default::default();
    }
    (
        std::env::var("WEBPROBE_SETTINGS_SEARCH").unwrap_or_default(),
        0,
    )
}

pub fn window(app: &mut App, ctx: &egui::Context) {
    if !app.shell.settings_open {
        // However it was closed, the next opening starts fresh: an empty
        // search and the whole tree, as Burp's does (#386).
        ctx.data_mut(|d| {
            d.remove::<(String, u8)>(state_id());
            d.remove::<String>(sought_id());
        });
        return;
    }
    let mut open = app.shell.settings_open;
    let mut close = false;
    let state_id = state_id();
    let stored: Option<(String, u8)> = ctx.data_mut(|d| d.get_temp(state_id));
    // A fresh opening starts each page at its top.
    let fresh = stored.is_none();
    let (mut query, mut pill) = stored.unwrap_or_else(qa_search);
    // The title bar and the margins come on top of this height.
    let room = ctx.content_rect();
    let height = (room.height() - 80.0).clamp(200.0, 600.0);
    crate::dialog::window("Settings")
        .default_pos(room.center() - egui::vec2(470.0, height / 2.0 + 30.0))
        .resizable(true)
        .default_width(940.0)
        .default_height(height)
        .show_dialog(ctx, &mut open, |ui| {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut query)
                        .hint_text("Search settings")
                        .desired_width(220.0),
                );
                ui.add_space(8.0);
                for (i, name) in ["All", "User", "Project"].iter().enumerate() {
                    if ui.selectable_label(pill == i as u8, *name).clicked() {
                        pill = i as u8;
                    }
                }
                ui.add_space(16.0);
                // Burp's settings menu: save, load and restore defaults.
                // Editing the path is not a menu selection. The default
                // close-on-any-click behavior dismisses the menu on focus.
                egui::containers::menu::MenuButton::new("Manage settings")
                    .config(egui::containers::menu::MenuConfig::new().close_behavior(
                        crate::file_chooser::close_behavior(ui.ctx(), &["settings_file"]),
                    ))
                    .ui(ui, |ui| manage_menu(app, ui));
            });
            ui.separator();
            let pages = visible_pages(&query, pill);
            // Keep the selected page while it is visible; otherwise show the
            // first match, so typing in the search box always lands on a page.
            if !pages.iter().any(|p| p.pane == app.shell.settings_help)
                && let Some(first) = page_to_open(&pages, &query)
            {
                app.shell.settings_help = first.pane;
            }
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.set_width(190.0);
                    if ui.button("Close").clicked() {
                        close = true;
                    }
                    ui.add_space(6.0);
                    // It scrolls: all of it is taller than most windows, and
                    // would stretch this one past the bottom of the app.
                    let list = egui::ScrollArea::vertical()
                        .id_salt("settings_list")
                        .auto_shrink([false, false]);
                    list.show(ui, |ui| {
                        let shown_id = state_id.with("shown");
                        let shown = ui.data(|d| d.get_temp::<usize>(shown_id));
                        let mut last_group = "";
                        for p in &pages {
                            if p.group != last_group {
                                if !last_group.is_empty() {
                                    ui.add_space(6.0);
                                }
                                ui.label(
                                    RichText::new(p.group)
                                        .strong()
                                        .size(12.5)
                                        .color(theme::ink()),
                                );
                                last_group = p.group;
                            }
                            ui.horizontal(|ui| {
                                ui.add_space(12.0);
                                let selected = app.shell.settings_help == p.pane;
                                let row = ui.selectable_label(selected, p.label);
                                if row.clicked() {
                                    app.shell.settings_help = p.pane;
                                }
                                // A page opened from elsewhere is in view here.
                                let place = PAGES.iter().position(|q| q.pane == p.pane);
                                if selected && (fresh || shown != place) {
                                    row.scroll_to_me(None);
                                    if let Some(place) = place {
                                        ui.data_mut(|d| d.insert_temp(shown_id, place));
                                    }
                                }
                            });
                        }
                        if pages.is_empty() {
                            ui.label(
                                RichText::new("No settings match.")
                                    .size(12.5)
                                    .color(theme::ink_dim()),
                            );
                        }
                    });
                });
                ui.separator();
                ui.vertical(|ui| {
                    if let Some(def) = pages.iter().find(|p| p.pane == app.shell.settings_help) {
                        ui.label(
                            RichText::new(match def.kind {
                                Kind::User => "User setting",
                                Kind::Project => "Project setting",
                            })
                            .size(11.5)
                            .color(theme::ink_faint()),
                        );
                        let pane = def.pane;
                        // Both axes scroll and the area keeps the dialog's size,
                        // so a wide page (Tasks) no longer stretches the window
                        // over the whole app and pushes the page list off screen.
                        let page_no = PAGES.iter().position(|p| p.pane == pane).unwrap_or(0);
                        let q = query.trim().to_lowercase();
                        // Each page keeps its own scroll position, so a page
                        // opened from the list starts at its top.
                        let mut area = egui::ScrollArea::both()
                            .id_salt(("settings_page", page_no))
                            .auto_shrink([false, false]);
                        if fresh {
                            area = area.scroll_offset(egui::Vec2::ZERO);
                        }
                        area.show(ui, |ui| {
                            // #1673: the search brings its first match on the
                            // page into view and outlines every match.
                            let key = format!("{q}\u{1}{page_no}");
                            let seek = !q.is_empty()
                                && ui.ctx().data(|d| d.get_temp::<String>(sought_id()))
                                    != Some(key.clone());
                            if seek {
                                // Labels off screen paint nothing; this pass
                                // is measured and then thrown away.
                                ui.set_clip_rect(egui::Rect::EVERYTHING);
                            }
                            let layer = ui.layer_id();
                            let start = ui
                                .ctx()
                                .graphics(|g| g.get(layer).map_or(0, |l| l.all_entries().len()));
                            page(app, ui, pane);
                            if q.is_empty() {
                                ui.ctx().data_mut(|d| d.remove::<String>(sought_id()));
                                return;
                            }
                            let hits = text_hits(ui.ctx(), layer, start, &q);
                            if seek {
                                if let Some(first) = hits.first() {
                                    ui.scroll_to_rect(
                                        first.expand(24.0),
                                        Some(egui::Align::Center),
                                    );
                                }
                                ui.ctx().data_mut(|d| d.insert_temp(sought_id(), key));
                                ui.ctx()
                                    .request_discard("settings search: scroll to the match");
                            } else {
                                for r in hits {
                                    ui.painter().rect_stroke(
                                        r.expand2(egui::vec2(3.0, 1.0)),
                                        3.0,
                                        egui::Stroke::new(1.5, theme::accent()),
                                        egui::StrokeKind::Outside,
                                    );
                                }
                            }
                        });
                    }
                });
            });
        });
    if !open || close {
        // #1670: forgotten in the frame that closes it. The check at the top
        // alone misses a close and a reopening that reach the app in one
        // frame (the gear is drawn before this window is).
        ctx.data_mut(|d| d.remove::<(String, u8)>(state_id));
        app.shell.settings_open = false;
        checkpoint_settings(app);
    } else {
        ctx.data_mut(|d| d.insert_temp(state_id, (query, pill)));
    }
}

/// Close the dialog from a page inside it (a link that leads elsewhere in the
/// app) the way its own Close button does, so the edits made before are
/// written as well (#941).
pub(crate) fn close(app: &mut App) {
    app.shell.settings_open = false;
    checkpoint_settings(app);
}

/// Settings edits belong to the project, and the minute autosave only watches
/// traffic counts: a project whose only change is a setting (a client
/// certificate, a scope rule) would otherwise wait for the next request or for
/// exit. Write it as the dialog closes — unless no project is in use yet or
/// the file at its path failed to load and must keep its contents.
fn checkpoint_settings(app: &mut App) {
    if crate::autosave_enabled() && !app.proj.chooser.open && !app.proj.load_failed {
        crate::project_io::autosave_project(app);
    }
}

/// Settings > Tools > Proxy, also shown on the Proxy tab's settings view.
pub(crate) fn proxy_options(app: &mut App, ui: &mut Ui) {
    // Burp: the gear tab opens Settings > Tools > Proxy (listeners, interception
    // rules, WebSockets, response modification).
    ui.label(
        RichText::new("Connection and listeners")
            .color(theme::ink())
            .size(14.0)
            .strong(),
    );
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Listen on")
                .size(13.0)
                .color(theme::ink_dim()),
        );
        ui.add(
            egui::TextEdit::singleline(&mut app.shell.port_txt)
                .desired_width(90.0)
                .font(egui::TextStyle::Monospace),
        );
        ui.label(
            RichText::new("(127.0.0.1, default 8080)")
                .size(12.0)
                .color(theme::ink_faint()),
        );
        if ui.button("Restart listener").clicked()
            && let Ok(p) = app.shell.port_txt.trim().parse::<u16>()
        {
            app.shared.listen.proxy_port.store(p, Ordering::SeqCst);
            app.shared.listen.restart.store(true, Ordering::SeqCst);
            app.shared
                .log(&format!("Restarting listener on 127.0.0.1:{p}"));
        }
    });
    ui.add_space(8.0);
    crate::proxy_settings::listeners_table(app, ui);
    ui.add_space(10.0);
    crate::proxy_settings::ca_buttons(app, ui);
    ui.add_space(10.0);
    crate::tool_pages::proxy_user_settings(ui);
    ui.add_space(10.0);
    crate::proxy_settings::intercept_rules_table(app, ui);
    ui.add_space(8.0);
    crate::proxy_settings::response_rules_and_pass_through(app, ui);
    ui.add_space(10.0);
    // Proxy settings > WebSockets: which directions are held while Intercept
    // is on (Burp default: both, ProjectDefaults intercept_web_sockets_messages).
    ui.label(
        RichText::new("WebSocket interception rules")
            .color(theme::ink())
            .size(14.0)
            .strong(),
    );
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        let mut client_flag = app.shared.ws.intercept_client.load(Ordering::SeqCst);
        if ui
            .checkbox(&mut client_flag, "Intercept client-to-server messages")
            .changed()
        {
            app.shared
                .ws
                .intercept_client
                .store(client_flag, Ordering::SeqCst);
        }
        let mut server_flag = app.shared.ws.intercept_server.load(Ordering::SeqCst);
        if ui
            .checkbox(&mut server_flag, "Intercept server-to-client messages")
            .changed()
        {
            app.shared
                .ws
                .intercept_server
                .store(server_flag, Ordering::SeqCst);
        }
    });
    ui.horizontal(|ui| {
        let mut f = app.shared.ws.intercept_in_scope.load(Ordering::SeqCst);
        if ui
            .checkbox(&mut f, "Only intercept in-scope messages")
            .changed()
        {
            app.shared.ws.intercept_in_scope.store(f, Ordering::SeqCst);
        }
        let mut f = app.shared.ws.strip_extensions.load(Ordering::SeqCst);
        if ui
            .checkbox(
                &mut f,
                "Strip Sec-WebSocket-Extensions headers in incoming requests",
            )
            .changed()
        {
            app.shared.ws.strip_extensions.store(f, Ordering::SeqCst);
        }
    });
    ui.add_space(10.0);
    // #941: the WebSocket rules live on Proxy > Match and replace, as in Burp.
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("WebSocket match and replace rules are on the Match and replace tab.")
                .size(12.5)
                .color(theme::ink_dim()),
        );
        if ui.link("Open it").clicked() {
            app.tab = crate::nav::Tab::Proxy;
            app.hist.proxy_sub = 3;
            close(app);
        }
    });
    ui.add_space(10.0);
    crate::tools::facts(
        ui,
        &[
            ("history cap", "none; all session entries retained"),
            (
                "HTTPS",
                "decrypted with per-host certificates signed by the local CA",
            ),
        ],
    );
    crate::tools::hint(
        ui,
        "For HTTPS without browser warnings, export and trust this CA in your browser or test profile. Its private key is kept in WebProbe's settings folder, in ca.json, which only your user can read.",
    );
    ui.add_space(10.0);
    crate::tools::upstream_options(app, ui);

    ui.add_space(8.0);
    crate::tools::hint(
        ui,
        "New rules are enabled with an empty pattern, like the original.",
    );
}

/// Burp's default resource pool, shared by every scan and crawl task: the
/// request limit, a delay between requests and automatic back-off.
fn resource_pool(app: &mut App, ui: &mut Ui) {
    use std::sync::atomic::Ordering;
    let note = |ui: &mut Ui, text: &str| {
        ui.label(RichText::new(text).size(12.5).color(theme::ink_dim()));
    };
    let title = |ui: &mut Ui, text: &str| {
        ui.label(RichText::new(text).strong().size(15.0).color(theme::ink()));
        ui.add_space(4.0);
    };
    title(ui, "Resource pool");
    note(
        ui,
        "Default resource pool: every scan and crawl task not assigned to a named pool shares it. A delay or a back-off holds the next request of those tasks.",
    );
    let permits = webprobe_core::resource_pool::pool_state(&app.shared);
    let mut p = permits.options();
    let before = p.clone();
    let mut limit = app.shared.scan_cfg.concurrency();
    ui.horizontal(|ui| {
        ui.checkbox(
            &mut p.concurrent_request_limit_enabled,
            "Maximum concurrent requests:",
        );
        ui.add_enabled(
            p.concurrent_request_limit_enabled,
            egui::DragValue::new(&mut limit).range(1..=webprobe_core::net::MAX_SCAN_CONCURRENCY),
        );
    });
    ui.horizontal(|ui| {
        ui.checkbox(
            &mut p.throttle_interval_enabled,
            "Delay between requests (milliseconds):",
        );
        ui.add_enabled(
            p.throttle_interval_enabled,
            egui::DragValue::new(&mut p.throttle_interval_millis).range(0..=3_600_000),
        );
    });
    ui.add_enabled_ui(p.throttle_interval_enabled, |ui| {
        crate::pool_ui::delay_kind(ui, &mut p);
    });
    ui.checkbox(
        &mut p.auto_backoff,
        "Automatically throttle when the target answers with these status codes:",
    );
    ui.add_enabled_ui(p.auto_backoff, |ui| {
        ui.indent("pool_backoff", |ui| {
            ui.checkbox(
                &mut p.auto_backoff_after_429_status_returned,
                "429 (Too Many Requests)",
            );
            ui.checkbox(
                &mut p.auto_backoff_after_503_status_returned,
                "503 (Service Unavailable)",
            );
            ui.horizontal(|ui| {
                ui.checkbox(
                    &mut p.custom_auto_backoff_status_codes_enabled,
                    "Other codes:",
                );
                let on = p.custom_auto_backoff_status_codes_enabled;
                crate::pool_ui::codes_field(ui, on, &mut p.custom_auto_backoff_status_codes);
            });
            note(
                ui,
                "Each matching answer adds a short delay (1 second) before the next request.",
            );
        });
    });
    if p != before {
        permits.set_options(p);
    }
    if limit != app.shared.scan_cfg.concurrency() {
        app.shared
            .scan_cfg
            .concurrency
            .store(limit, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(query: &str, pill: u8) -> Vec<&'static str> {
        visible_pages(query, pill).iter().map(|p| p.label).collect()
    }

    #[test]
    fn tree_follows_burps_groups_in_order() {
        let groups: Vec<&str> = PAGES.iter().map(|p| p.group).fold(Vec::new(), |mut v, g| {
            if v.last() != Some(&g) {
                v.push(g);
            }
            v
        });
        assert_eq!(
            groups,
            [
                "Tools",
                "Project",
                "Sessions",
                "Network",
                "User interface",
                "Suite",
                "Extensions",
                "Configuration library"
            ]
        );
        assert_eq!(
            labels("", 0)[..5],
            ["Proxy", "Intruder", "Repeater", "Sequencer", "Comparer"]
        );
        assert_eq!(labels("", 0).len(), PAGES.len());
    }

    #[test]
    fn pills_and_search_narrow_the_tree() {
        assert_eq!(
            labels("", 1),
            [
                "Intruder",
                "Repeater",
                "Comparer",
                "Embedded browser",
                "Automatic backup",
                "Appearance",
                "Message editor",
                "Side panel",
                "Hotkeys",
                "Project file",
                "Startup behavior",
                "Shutdown behavior",
                "Temporary files location",
                "Performance",
                "REST API",
                "Extensions",
                "Configuration library"
            ]
        );
        assert_eq!(
            labels("", 2),
            [
                "Proxy",
                "Sequencer",
                "Scope",
                "Collaborator",
                "Tasks",
                "Logging",
                "Sessions",
                "Connections",
                "DNS",
                "TLS",
                "HTTP"
            ]
        );
        // Search matches labels, groups and keywords, case-insensitively.
        assert_eq!(
            labels("COOKIE", 0),
            ["Proxy", "Intruder", "Repeater", "Tasks", "Sessions"]
        );
        assert_eq!(labels("listeners", 0), ["Proxy"]);
        assert_eq!(
            labels("tools", 0),
            [
                "Proxy",
                "Intruder",
                "Repeater",
                "Sequencer",
                "Comparer",
                "Embedded browser"
            ]
        );
        assert_eq!(labels("cookie", 1), ["Intruder", "Repeater"]);
        assert!(labels("no-such-setting", 0).is_empty());
        // And the names of the controls (#2060).
        assert_eq!(labels("Robots.txt", 0), ["Tasks"]);
        assert_eq!(labels("desync", 0), ["Tasks"]);
        assert_eq!(labels("sign request", 0), ["Sessions"]);
        assert_eq!(labels("wrap text", 0), ["Side panel"]);
        // A page about it is opened before one with a control of the name.
        let opened = page_to_open(&visible_pages("cookie", 0), "Cookie ").map(|p| p.label);
        assert_eq!(opened, Some("Repeater"));
        let opened = page_to_open(&visible_pages("jython", 0), "jython").map(|p| p.label);
        assert_eq!(opened, Some("Extensions"));
    }

    /// #2060: every check box and radio button that a page shows at first is
    /// found by its name (the box of an audit check has none). Not asked of
    /// the library, whose editor is the Tasks page's.
    #[test]
    fn the_search_finds_the_controls_by_their_names() {
        use egui::accesskit::Role;
        webprobe_active_checks::register();
        webprobe_passive_checks::register();
        let mut app = App::new(webprobe_core::net::Shared::in_memory());
        let mut missed = Vec::new();
        for def in PAGES {
            if def.pane == SettingsPane::ConfigurationLibrary {
                continue;
            }
            let ctx = egui::Context::default();
            ctx.enable_accesskit();
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1400.0, 6000.0),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(raw, |ui| page(&mut app, ui, def.pane));
            let update = out.platform_output.accesskit_update.take();
            out.drop_without_applying_deltas();
            for (_, node) in update.iter().flat_map(|u| &u.nodes) {
                let name = node.label().unwrap_or_default().trim();
                if matches!(node.role(), Role::CheckBox | Role::RadioButton)
                    && !name.is_empty()
                    && !visible_pages(name, 0).iter().any(|p| p.pane == def.pane)
                {
                    missed.push(format!("{}: {name}", def.label));
                }
            }
        }
        assert!(
            missed.is_empty(),
            "add these to settings_names.rs:\n{}",
            missed.join("\n")
        );
    }

    /// #506's Settings check: a project whose only change is a setting (a
    /// TLS pass-through host) has no traffic to move the autosave signature,
    /// so closing the dialog is what writes it.
    #[test]
    fn closing_the_dialog_writes_a_settings_only_project() {
        let dir = std::env::temp_dir().join(format!("wp-settings-save-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("project.json");
        let mut app = App::new(webprobe_core::net::Shared::in_memory());
        app.proj.path = path.display().to_string();
        app.shared
            .egress
            .tls_bypass
            .lock()
            .push("bank.example".into());
        checkpoint_settings(&mut app);
        webprobe_core::project::wait_for_saves();
        let text = std::fs::read_to_string(&path).expect("the checkpoint wrote the project");
        assert!(text.contains("bank.example"), "the setting is in the file");
        // Nothing is written while the start chooser still has no project.
        let mut at_chooser = App::new(webprobe_core::net::Shared::in_memory());
        at_chooser.proj.chooser.open = true;
        at_chooser.proj.path = dir.join("chooser.json").display().to_string();
        checkpoint_settings(&mut at_chooser);
        webprobe_core::project::wait_for_saves();
        assert!(!dir.join("chooser.json").exists());
        // Nor over a file that failed to load.
        let mut failed = App::new(webprobe_core::net::Shared::in_memory());
        failed.proj.load_failed = true;
        failed.proj.path = dir.join("failed.json").display().to_string();
        checkpoint_settings(&mut failed);
        webprobe_core::project::wait_for_saves();
        assert!(!dir.join("failed.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
