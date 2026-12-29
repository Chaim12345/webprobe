// Menu bar contents beyond the simple items in ui.rs.
//
// Item names and order follow Burp build 52685: Intruder menu burp.Zcur,
// Repeater menu burp.Zcu0, Help menu burp.Zup4, Project menu burp.Zpn_.
// Items WebProbe has no backend for are shown disabled.

use crate::dialog::WindowExt as _;
use eframe::egui::{self, RichText, Ui};

use crate::App;
use crate::feedback::{self, Level};
use crate::net;
use crate::theme;
use crate::ui::Tab;

fn off(ui: &mut Ui, label: &str) {
    ui.add_enabled(false, egui::Button::new(label));
}

pub fn project_window_id() -> egui::Id {
    egui::Id::unique("project_file_window")
}

/// The path "Save copy" writes to: the project path with `-copy` before the
/// extension (`a/b/site.json` -> `a/b/site-copy.json`).
pub fn copy_path(project_path: &str) -> String {
    let p = std::path::Path::new(project_path);
    let stem = p
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "project".into());
    let name = match p.extension() {
        Some(ext) => format!("{stem}-copy.{}", ext.to_string_lossy()),
        None => format!("{stem}-copy"),
    };
    p.with_file_name(name).to_string_lossy().into_owned()
}

/// Project > Save copy: write the current state next to the project file
/// without changing which file the project is saved to.
pub fn save_project_copy(app: &mut App) {
    let original = app.proj.path.clone();
    app.proj.path = copy_path(&original);
    let target = app.proj.path.clone();
    // Not quiet: the user asked for this file, and the save says that it is
    // there. A quiet one goes elsewhere while a crashed project waits.
    let saved = crate::project_io::save_project(app, false);
    app.proj.path = original;
    // An older copy may be there: that the file exists says nothing (#1838).
    if let Err(e) = saved {
        feedback::toast(
            Level::Error,
            format!("Could not save a project copy to {target}: {e}"),
        );
    }
}

/// The small window behind Project > Import project file / Project file...:
/// the path with Save and Load.
pub fn project_window(app: &mut App, ctx: &egui::Context) {
    let id = project_window_id();
    let mut open: bool = ctx.data_mut(|d| d.get_temp(id)).unwrap_or(false);
    if !open {
        return;
    }
    crate::dialog::window("Project file").default_pos(crate::theme::window_pos(ctx)).resizable(false).show_dialog(ctx, &mut open, |ui| {
        ui.label(RichText::new("Save the project to a file, or load (import) a project file into this session.").size(12.5).color(theme::ink_dim()));
        ui.add_space(4.0);
        crate::project_start::project_file_box(app, ui);
        crate::project_io::project_controls(app, ui);
        crate::held_back_ui::controls(app, ui);
    });
    ctx.data_mut(|d| d.insert_temp(id, open));
}

pub fn burp_items_window_id() -> egui::Id {
    egui::Id::unique("burp_items_import_window")
}

/// Project > Import Burp items (XML) (roadmap review G-6): Burp's "Save
/// items" file into Proxy history. WebProbe cannot open Burp's binary
/// project files; this is the documented way across.
pub fn burp_items_window(app: &mut App, ctx: &egui::Context) {
    let id = burp_items_window_id();
    let mut open: bool = ctx.data_mut(|d| d.get_temp(id)).unwrap_or(false);
    if !open {
        return;
    }
    let path_id = egui::Id::unique("burp_items_import_path");
    let mut path: String = ctx.data_mut(|d| d.get_temp(path_id)).unwrap_or_default();
    let mut done = false;
    crate::dialog::window("Import Burp items").default_pos(crate::theme::window_pos(ctx)).resizable(false).show_dialog(ctx, &mut open, |ui| {
        ui.label(RichText::new("A file written by Burp's Save items (Proxy history or Target site map, XML). Its requests and responses are added to Proxy history.").size(12.5).color(theme::ink_dim()));
        ui.add_space(4.0);
        crate::file_chooser::path_field(ui, "burp_items_import", &mut path, "/path/to/items.xml", 420.0, crate::file_chooser::Mode::Open);
        ui.add_space(4.0);
        if ui.add_enabled(!path.trim().is_empty(), egui::Button::new("Import")).clicked() {
            let file = path.trim().to_string();
            match std::fs::read_to_string(&file)
                .map_err(|e| e.to_string())
                .and_then(|t| webprobe_core::burp_items::parse(&t).map_err(|e| e.to_string()))
            {
                Ok(items) => {
                    let n = webprobe_core::burp_items::import_into_history(&app.shared, items);
                    feedback::toast(Level::Success, webprobe_core::util::plurals(format!("{n} item(s) imported into Proxy history")));
                    done = true;
                }
                Err(e) => feedback::toast(Level::Error, format!("{file}: {e}")),
            }
        }
    });
    ctx.data_mut(|d| {
        d.insert_temp(id, open && !done);
        d.insert_temp(path_id, path);
    });
}

pub fn burp_project_window_id() -> egui::Id {
    egui::Id::unique("burp_project_import_window")
}

/// Project > Import Burp project file (.burp): choose the file and where it
/// goes. It opens by itself when Project > Open is given a Burp project, and
/// shows the summary once the import is done.
pub fn burp_project_window(app: &mut App, ctx: &egui::Context) {
    let id = burp_project_window_id();
    let path_id = egui::Id::unique("burp_project_import_path");
    let mut open: bool = ctx.data_mut(|d| d.get_temp(id)).unwrap_or(false);
    let mut path: String = ctx.data_mut(|d| d.get_temp(path_id)).unwrap_or_default();
    if let Some(offered) = app.proj.burp_offer.take() {
        path = offered;
        open = true;
    }
    burp_summary_window(app, ctx);
    if open {
        let mut into = None;
        crate::dialog::window("Import Burp project").default_pos(crate::theme::window_pos(ctx)).resizable(false).show_dialog(ctx, &mut open, |ui| {
            ui.label(RichText::new("A Burp Suite project file (.burp), closed in Burp. It is only read. History, site map, Repeater tabs, issues, scope, Organizer and WebSocket messages are imported; the summary lists what is left out.").size(12.5).color(theme::ink_dim()));
            ui.add_space(4.0);
            crate::file_chooser::path_field(ui, "burp_project_import", &mut path, "/path/to/project.burp", 420.0, crate::file_chooser::Mode::Open);
            ui.add_space(4.0);
            let ready = !path.trim().is_empty() && app.proj.opening.is_none();
            ui.horizontal(|ui| {
                if ui.add_enabled(ready, egui::Button::new("New project from this file")).clicked() {
                    into = Some(false);
                }
                if ui
                    .add_enabled(ready, egui::Button::new("Add to the current project"))
                    .on_hover_text("Running scans and attacks stop")
                    .clicked()
                {
                    into = Some(true);
                }
            });
        });
        if let Some(add) = into {
            match crate::project_start::import_burp_in_background(app, path.trim(), add) {
                Ok(()) => open = false,
                Err(e) => feedback::toast(Level::Error, e),
            }
        }
    }
    ctx.data_mut(|d| {
        d.insert_temp(id, open);
        d.insert_temp(path_id, path);
    });
}

pub fn burp_export_window_id() -> egui::Id {
    egui::Id::unique("burp_project_export_window")
}

/// Project > Export as Burp project file (.burp): add what Burp does not
/// have to a copy of the project it came from, or of one named
/// here. The writing runs on a worker thread; its report is shown in the
/// same dialog an import uses.
pub fn burp_export_window(app: &mut App, ctx: &egui::Context) {
    if let Some(job) = &app.proj.burp_export {
        let done = job.lock().take();
        match done {
            Some(lines) => {
                app.proj.import_summary = Some(lines);
                app.proj.burp_export = None;
            }
            None => ctx.request_repaint_after(std::time::Duration::from_millis(100)),
        }
    }
    let id = burp_export_window_id();
    let mut open: bool = ctx.data_mut(|d| d.get_temp(id)).unwrap_or(false);
    if !open {
        return;
    }
    let base_id = egui::Id::unique("burp_project_export_base");
    let out_id = egui::Id::unique("burp_project_export_out");
    let count_id = egui::Id::unique("burp_project_export_count");
    let origin = webprobe_core::burp_project::origin(&app.shared);
    let mut base: String = ctx
        .data_mut(|d| d.get_temp(base_id))
        .unwrap_or_else(|| origin.as_ref().map(|o| o.path.clone()).unwrap_or_default());
    let mut out: String = ctx.data_mut(|d| d.get_temp(out_id)).unwrap_or_default();
    let tabs = app.shared.repeaters.lock().len();
    let issues = app.shared.issues.lock().len();
    let pinned = app.shared.organizer().lock().items.len();
    let rows = app.shared.history.len() + tabs + issues + pinned;
    let mut start = false;
    crate::dialog::window("Export as Burp project").default_pos(crate::theme::window_pos(ctx)).resizable(false).show_dialog(ctx, &mut open, |ui| {
        ui.label(RichText::new("Adds what Burp does not have to a copy of a Burp project: history, site map entries, changed notes and highlights, Repeater tabs, issues and Organizer items. The base file is only read.").size(12.5).color(theme::ink_dim()));
        ui.add_space(4.0);
        ui.label("Base project (when empty: the imported file, or a new project if none was imported)");
        crate::file_chooser::path_field(ui, "burp_export_base", &mut base, "/path/to/project.burp", 420.0, crate::file_chooser::Mode::Open);
        ui.label("New file");
        crate::file_chooser::path_field(ui, "burp_export_out", &mut out, "/path/to/continued.burp", 420.0, crate::file_chooser::Mode::Save);
        ui.add_space(4.0);
        // Counted again only when the base or the history changes: it reads
        // the base's header and every row.
        let key = (base.trim().to_string(), rows);
        let kept: Option<((String, usize), usize)> = ui.data_mut(|d| d.get_temp(count_id));
        let count = match kept {
            Some((held, count)) if held == key => count,
            _ => {
                let chosen = (!key.0.is_empty()).then(|| std::path::Path::new(&key.0));
                let count = webprobe_core::burp_project::pending_count(&app.shared, chosen);
                ui.data_mut(|d| d.insert_temp(count_id, (key.clone(), count)));
                count
            }
        };
        ui.label(webprobe_core::util::plurals(format!("{count} item(s) will be written")));
        let ready = !out.trim().is_empty() && app.proj.burp_export.is_none();
        start = ui.add_enabled(ready, egui::Button::new("Export")).clicked();
    });
    if start {
        let shared = app.shared.clone();
        let (from, to) = (
            (!base.trim().is_empty()).then(|| std::path::PathBuf::from(base.trim())),
            std::path::PathBuf::from(out.trim()),
        );
        let slot = std::sync::Arc::new(webprobe_core::sync::Mutex::new(None));
        let report = slot.clone();
        let spawned = webprobe_core::util::try_spawn_named("burp-export", move || {
            let lines =
                match webprobe_core::burp_project::export_session(&shared, from.as_deref(), &to) {
                    Ok(done) => done.lines(),
                    Err(e) => vec![format!("Export failed: {e}")],
                };
            *report.lock() = Some(lines);
        });
        match spawned {
            Ok(_) => {
                app.proj.burp_export = Some(slot);
                open = false;
            }
            Err(e) => feedback::toast(Level::Error, format!("no thread to export on: {e}")),
        }
    }
    ctx.data_mut(|d| {
        d.insert_temp(id, open);
        d.insert_temp(base_id, base);
        d.insert_temp(out_id, out);
    });
}

fn burp_summary_window(app: &mut App, ctx: &egui::Context) {
    let Some(lines) = &app.proj.import_summary else {
        return;
    };
    let mut open = true;
    let mut done = false;
    crate::dialog::window("Burp project")
        .default_pos(crate::theme::window_pos(ctx))
        .resizable(false)
        .show_dialog(ctx, &mut open, |ui| {
            ui.set_max_width(560.0);
            egui::ScrollArea::vertical()
                .max_height(360.0)
                .show(ui, |ui| {
                    for line in lines {
                        ui.label(line);
                    }
                });
            ui.add_space(4.0);
            done = ui.button("Close").clicked();
        });
    if done || !open {
        app.proj.import_summary = None;
    }
}

pub fn intruder_menu(app: &mut App, ui: &mut Ui) {
    let has_request = !app.intr.req.trim().is_empty();
    if ui
        .add_enabled(has_request, egui::Button::new("Start attack"))
        .clicked()
    {
        let request = app.intr.req.clone();
        if let Err(e) = crate::intruder_ui::start_attack(app, &request) {
            feedback::toast(Level::Error, e);
        }
        app.tab = Tab::Intruder;
        ui.close();
    }
    // Burp lists the attacks saved in the project; WebProbe also lists the
    // ones kept in memory (marked so), as its Dashboard does.
    ui.menu_button("Open saved attack", |ui| {
        let kept: Vec<(usize, String, bool)> = app
            .dash
            .attacks
            .entries
            .iter()
            .map(|e| (e.number, e.title.clone(), e.saved))
            .collect();
        if kept.is_empty() {
            off(ui, "No saved attacks");
        }
        for (number, title, saved) in kept {
            let label = if saved {
                title
            } else {
                format!("{title} (in memory)")
            };
            if ui.button(label).clicked() {
                open_saved_attack(app, number);
                ui.close();
            }
        }
    });
    ui.separator();
    if ui
        .add_enabled(has_request, egui::Button::new("Send to Repeater"))
        .clicked()
    {
        intruder_request_to_repeater(app);
        ui.close();
    }
    ui.separator();
    for (label, save) in [("Save attack config", true), ("Load attack config", false)] {
        ui.menu_button(label, |ui| {
            for (item, with_positions) in [
                ("With payload positions", true),
                ("Without payload positions", false),
            ] {
                if ui.button(item).clicked() {
                    crate::intruder_ui::attack_config::open(ui.ctx(), save, with_positions);
                    ui.close();
                }
            }
        });
    }
    // Burp copies the configuration to another Intruder tab: a new tab gets
    // this tab's attack type, payloads and settings (and, with positions,
    // its target and marked request).
    ui.menu_button("Copy attack config", |ui| {
        for (item, with_positions) in [
            ("With payload positions", true),
            ("Without payload positions", false),
        ] {
            if ui.button(item).clicked() {
                copy_attack_config_to_new_tab(app, with_positions);
                ui.close();
            }
        }
    });
    ui.separator();
    // The same user settings as Settings > Tools > Intruder.
    let before = crate::ui_prefs::with(|p| p.tools.clone());
    let mut prefs = before.clone();
    ui.menu_button("New tab behavior", |ui| {
        use crate::ui_prefs::NewIntruderTab;
        for (value, label) in [
            (NewIntruderTab::Default, "Use default attack configuration"),
            (
                NewIntruderTab::CopyFirst,
                "Copy configuration from first tab",
            ),
            (NewIntruderTab::CopyLast, "Copy configuration from last tab"),
        ] {
            if ui.radio(prefs.intruder_new_tab == value, label).clicked() {
                prefs.intruder_new_tab = value;
                ui.close();
            }
        }
    });
    ui.menu_button("Automatic payload positions", |ui| {
        if ui
            .radio(
                !prefs.intruder_append_payloads,
                "Replace base parameter value",
            )
            .clicked()
        {
            prefs.intruder_append_payloads = false;
            ui.close();
        }
        if ui
            .radio(
                prefs.intruder_append_payloads,
                "Append to base parameter value",
            )
            .clicked()
        {
            prefs.intruder_append_payloads = true;
            ui.close();
        }
    });
    if prefs != before {
        crate::ui_prefs::update(|p| p.tools = prefs);
    }
    // Both are Settings > Tools > Intruder: the custom payload-list
    // directory and "Behavior when closing result windows".
    for label in [
        "Configure predefined payload lists",
        "Close attack results preferences",
    ] {
        if ui.button(label).clicked() {
            app.shell.settings_help = crate::nav::SettingsPane::Intruder;
            app.shell.settings_open = true;
            ui.close();
        }
    }
    ui.separator();
    ui.menu_button("Scan defined insertion points", |ui| {
        for (label, mode) in [
            ("Do passive scan", webprobe_core::audit_plan::Mode::Passive),
            ("Do active scan", webprobe_core::audit_plan::Mode::Active),
        ] {
            if ui.button(label).clicked() {
                scan_defined_insertion_points(app, mode);
                ui.close();
            }
        }
    });
}

/// Intruder > Open saved attack: show a kept attack's results window.
pub fn open_saved_attack(app: &mut App, number: usize) {
    if let Some(e) = app.dash.attacks.get_mut(number) {
        e.win.open = true;
    }
}

/// Intruder > Copy attack config: open a new tab holding this tab's
/// configuration, with or without its target and payload positions.
pub fn copy_attack_config_to_new_tab(app: &mut App, with_positions: bool) {
    let file = crate::intruder_ui::attack_config::attack_config(app, with_positions);
    app.intr.new_tab(None);
    crate::intruder_ui::attack_config::apply_attack_config(app, &file, with_positions);
    app.tab = Tab::Intruder;
}

/// Intruder's "Scan defined insertion points": queue a Dashboard task that
/// audits only the marked positions. The baseline request is sent off the
/// UI thread; a request with no or unbalanced markers is refused at once.
pub fn scan_defined_insertion_points(app: &mut App, mode: webprobe_core::audit_plan::Mode) {
    // The tags that came with the traffic stay text in the scan's request.
    let marked = webprobe_core::conversion_tags::for_marked_scan(
        &app.shared,
        &app.intr.req,
        &app.intr.text_tags,
    );
    if let Err(e) = webprobe_core::scan::audit_ranges::marked_request(&marked) {
        feedback::toast(Level::Error, e.to_string());
        return;
    }
    let (host, port, https) = target_parts(&app.intr.target, app.intr.https);
    let shared = app.shared.clone();
    webprobe_core::util::spawn_contained("scan-marked-points", move || {
        match webprobe_core::scan::audit_ranges::queue_marked_audit(
            &shared, &marked, &host, port, https, mode, None,
        ) {
            Ok(_) => feedback::toast(
                Level::Success,
                "Scan of the defined insertion points added to the Dashboard",
            ),
            Err(e) => feedback::toast(Level::Error, e.to_string()),
        }
    });
    app.tab = Tab::Dashboard;
}

/// Open the Intruder request (payload markers removed) in a new Repeater tab.
pub fn intruder_request_to_repeater(app: &mut App) {
    let request = app.intr.req.replace('\u{a7}', "");
    let (host, port, https) = target_parts(&app.intr.target, app.intr.https);
    let mut reps = app.shared.repeaters.lock();
    let id = app.shared.rep.new_tab_id();
    // What Intruder does not read as a tag is not one here either.
    use webprobe_core::conversion_tags::{TagTool, switched_on, traffic};
    if !switched_on(&app.shared, TagTool::Intruder) {
        traffic::came_with_traffic(&app.shared, id, request.as_bytes());
    } else {
        let names: Vec<String> = app.intr.text_tags.iter().cloned().collect();
        traffic::restore(&app.shared, id, &names);
    }
    reps.push(net::RepTab {
        id,
        name: id.to_string(),
        host,
        port,
        https,
        request,
        response: None,
        result_line: String::new(),
        history: Vec::new(),
        response_sources: Vec::new(),
        hist_pos: 0,
        ws: None,
    });
    app.repeater.sel = reps.len() - 1;
    drop(reps);
    app.tab = Tab::Repeater;
}

/// Host, port and TLS flag of an Intruder target such as
/// `https://app.test:8443` (scheme and port optional).
pub fn target_parts(target: &str, https_default: bool) -> (String, u16, bool) {
    let t = target.trim();
    let (https, rest) = match t.split_once("://") {
        Some((scheme, rest)) => (scheme.eq_ignore_ascii_case("https"), rest),
        None => (https_default, t),
    };
    let rest = rest.split('/').next().unwrap_or(rest);
    let default = if https { 443 } else { 80 };
    match rest.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => {
            (h.to_string(), p.parse().unwrap_or(default), https)
        }
        _ => (rest.to_string(), default, https),
    }
}

pub fn repeater_menu(app: &mut App, ui: &mut Ui) {
    ui.checkbox(&mut app.repeater.update_cl, "Update Content-Length");
    // Responses are always shown decoded here; Burp's switch is on by default.
    let mut always = true;
    ui.add_enabled(
        false,
        egui::Checkbox::new(&mut always, "Unpack compressed responses"),
    );
    ui.menu_button("Follow redirections", |ui| {
        for m in crate::repeater_ops::FollowMode::ALL {
            if ui.radio(app.rops.follow == m, m.label()).clicked() {
                app.rops.follow = m;
                ui.close();
            }
        }
    });
    ui.checkbox(
        &mut app.rops.process_cookies,
        "Process cookies in redirections",
    );
    ui.checkbox(
        &mut app.rops.enforce_protocol_in_redirections,
        "Enforce protocol choice on cross-domain redirections",
    );
    ui.checkbox(
        &mut app.rops.normalize_line_endings,
        "Normalize HTTP/1 line endings",
    );
    ui.checkbox(&mut app.rops.reuse_h1, "Enable HTTP/1 connection reuse");
    ui.checkbox(&mut app.rops.reuse_h2, "Enable HTTP/2 connection reuse");
    ui.checkbox(
        &mut app.rops.h2_strip_connection,
        "Strip Connection header over HTTP/2",
    );
    ui.checkbox(&mut app.rops.h2_alpn_override, "Allow HTTP/2 ALPN override");
    ui.menu_button("Streaming response timeout", |ui| {
        // Burp's setting (Tools > Repeater > Streaming responses): seconds,
        // 0 turns the timeout off.
        let streaming_slot = app.shared.streaming();
        let mut streaming = streaming_slot.lock();
        let mut seconds = streaming.repeater_idle_ms / 1000;
        ui.horizontal(|ui| {
            ui.label("Streaming response timeout (seconds):");
            if ui
                .add(egui::DragValue::new(&mut seconds).range(0..=2_147_483))
                .on_hover_text(
                    "How long Repeater keeps a streaming connection open while no data arrives. 0 turns the timeout off.",
                )
                .changed()
            {
                streaming.repeater_idle_ms = seconds * 1000;
            }
        });
    });
    ui.separator();
    ui.menu_button("Action", |ui| {
        if ui.button("Send request").clicked() {
            crate::ui::repeater_send(app);
            ui.close();
        }
        ui.separator();
        repeater_request_entries(app, ui);
    });
}

/// Repeater > Action: what the request editor's context menu offers, on the
/// selected tab.
fn repeater_request_entries(app: &mut App, ui: &mut Ui) {
    let (selection, has_response) = {
        let reps = app.shared.repeaters.lock();
        let tab = reps.get(app.repeater.sel.min(reps.len().saturating_sub(1)));
        (
            tab.and_then(|t| {
                crate::repeater_ops::selected_text(&t.request, app.repeater.req_pane.sel)
            }),
            tab.is_some_and(|t| t.response.is_some()),
        )
    };
    if let Some(action) = crate::repeater_ops::request_menu(
        ui,
        &mut app.rops,
        selection.is_some(),
        selection.as_deref(),
        has_response,
        !webprobe_core::tool_settings::get(&app.shared).collaborator_off,
    ) {
        let ctx = ui.ctx().clone();
        crate::ui::run_repeater_action(app, &ctx, action);
    }
}

/// A menu item that opens the page with the releases in the user's browser.
fn releases_page(ui: &mut Ui, label: &str) {
    if ui.button(label).clicked() {
        let page = crate::update_check::PAGE;
        ui.ctx().open_url(egui::OpenUrl::new_tab(page));
        ui.close();
    }
}

pub fn help_menu(app: &mut App, ui: &mut Ui) {
    if ui.button("WebProbe documentation").clicked() {
        crate::help_guides::open(ui.ctx(), 0);
        ui.close();
    }
    if ui.button("Getting started").clicked() {
        app.shell.onboarding_hidden = false;
        app.tab = Tab::Dashboard;
        ui.close();
    }
    off(ui, "Using WebProbe");
    if ui.button("Keyboard shortcuts").clicked() {
        app.shell.settings_help = crate::nav::SettingsPane::Hotkeys;
        app.shell.settings_open = true;
        ui.close();
    }
    ui.separator();
    off(ui, "Support Center");
    releases_page(ui, "Release notes");
    off(ui, "Report bug");
    ui.separator();
    if ui.button("Diagnostics").clicked() {
        // What is running in the background right now (AR-06).
        app.shared.log(&format!(
            "Diagnostics: workers running: {}",
            webprobe_core::util::live_workers_summary()
        ));
        app.shell.event_log_open = true;
        ui.close();
    }
    if ui.button("Health check for WebProbe's browser").clicked() {
        match crate::crawl::chromium_binary() {
            Some(bin) => feedback::toast(Level::Success, format!("Browser found: {bin}")),
            None => feedback::toast(
                Level::Warn,
                "No Chromium or Chrome browser was found on this machine",
            ),
        }
        ui.close();
    }
    ui.separator();
    if ui.button("License").clicked() {
        feedback::toast(Level::Info, "WebProbe needs no licence key");
        ui.close();
    }
    if ui.button("Check for updates").clicked() {
        crate::update_check::start();
        ui.close();
    }
    releases_page(ui, "Download other installers");
    off(ui, "Clean WebProbe from computer");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_path_keeps_the_directory_and_extension() {
        // As paths: Windows joins the name with its own separator.
        let copy = |path: &str| std::path::PathBuf::from(copy_path(path));
        for (path, want) in [
            ("/home/u/site.json", "/home/u/site-copy.json"),
            ("webprobe-project.json", "webprobe-project-copy.json"),
            ("/tmp/noext", "/tmp/noext-copy"),
            ("/tmp/a.b/c.d.json", "/tmp/a.b/c.d-copy.json"),
        ] {
            assert_eq!(copy(path), std::path::Path::new(want));
        }
    }

    #[test]
    fn intruder_targets_split_into_host_port_and_scheme() {
        assert_eq!(
            target_parts("https://app.test", false),
            ("app.test".to_string(), 443, true)
        );
        assert_eq!(
            target_parts("http://127.0.0.1:3001", true),
            ("127.0.0.1".to_string(), 3001, false)
        );
        assert_eq!(
            target_parts("app.test:8443", true),
            ("app.test".to_string(), 8443, true)
        );
        assert_eq!(
            target_parts("app.test", false),
            ("app.test".to_string(), 80, false)
        );
        assert_eq!(
            target_parts("https://app.test:8443/path", false),
            ("app.test".to_string(), 8443, true)
        );
    }

    /// Copy attack config opens a new tab with this tab's payloads; the
    /// request and target come along only "With payload positions".
    #[test]
    fn copy_attack_config_opens_a_new_tab_with_the_configuration() {
        for with_positions in [true, false] {
            let mut app = App::new(net::Shared::in_memory());
            app.intr.req = "GET /?q=\u{a7}1\u{a7} HTTP/1.1\r\nHost: a.test\r\n\r\n".into();
            app.intr.target = "https://a.test".into();
            app.intr.sets = vec!["one\ntwo".into()];
            copy_attack_config_to_new_tab(&mut app, with_positions);
            assert_eq!(app.intr.tab_names(), vec!["1", "2"]);
            assert_eq!(app.intr.active_tab(), 1);
            assert_eq!(app.intr.sets, vec!["one\ntwo".to_string()]);
            assert_eq!(app.intr.req.contains('\u{a7}'), with_positions);
            assert_eq!(app.intr.target == "https://a.test", with_positions);
        }
    }
}
