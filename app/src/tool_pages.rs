//! The tools' settings that live on the Settings pages only: the user
//! settings kept in `UiPrefs`, the project settings kept in
//! `webprobe_core::tool_settings`, and the few things that watch the app for
//! them (interception at start, the scope's first entry, the Repeater's
//! default tab group).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use eframe::egui::{self, RichText, Ui};
use serde_json::{Map, Value};
use webprobe_core::tool_settings::{self, BrowserUserOptions, ToolSettings};

use crate::App;
use crate::repeater_ops::TabView;
use crate::theme;
use crate::ui_prefs::{self, InterceptAtStart, NewIntruderTab, ScopeLogging, ToolPrefs};
use crate::widgets::settled;

fn heading(ui: &mut Ui, text: &str) {
    ui.add_space(8.0);
    ui.label(RichText::new(text).color(theme::ink()).size(13.0).strong());
    ui.add_space(2.0);
}

fn dim(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(12.5).color(theme::ink_dim()));
}

/// Save the user settings if `change` altered them.
fn edit_prefs(change: impl FnOnce(&mut ToolPrefs)) {
    let before = ui_prefs::with(|p| p.tools.clone());
    let mut after = before.clone();
    change(&mut after);
    if after != before {
        ui_prefs::update(|p| p.tools = after);
    }
}

/// Put the project settings in force if `change` altered them.
fn edit_project(app: &App, change: impl FnOnce(&mut ToolSettings)) {
    let before = tool_settings::get(&app.shared);
    let mut after = before.clone();
    change(&mut after);
    if after != before {
        tool_settings::set(&app.shared, after);
    }
}

/// What the user settings decide once, when the app is made.
pub(crate) fn apply_start(app: &mut App) {
    let prefs = ui_prefs::with(|p| p.tools.clone());
    if prefs.intercepts_at_start() {
        app.shared.intercept.on.store(true, Ordering::SeqCst);
    }
    if prefs.repeater_scrolling_tabs {
        app.rops.tab_view = TabView::Scrolling;
    }
    if prefs.intruder_panel_collapsed {
        app.intr.dock = 3;
    }
}

/// Once a frame: remember what "Restore" needs and the tab view, ask about
/// logging when the scope gets its first entry, and put new Repeater tabs in
/// the default group.
pub(crate) fn frame(app: &mut App, ctx: &egui::Context) {
    let (restore, last, scrolling) = ui_prefs::with(|p| {
        (
            p.tools.intercept_at_start == InterceptAtStart::Restore,
            p.tools.last_intercept,
            p.tools.repeater_scrolling_tabs,
        )
    });
    let on = app.shared.intercept.on.load(Ordering::SeqCst);
    if restore && on != last {
        ui_prefs::update(|p| p.tools.last_intercept = on);
    }
    let now_scrolling = app.rops.tab_view == TabView::Scrolling;
    if now_scrolling != scrolling {
        ui_prefs::update(|p| p.tools.repeater_scrolling_tabs = now_scrolling);
    }
    scope_first_entry(app, ctx, ui_prefs::with(|p| p.tools.scope_logging));
    crate::repeater_groups::adopt_new_tabs(app);
}

fn scope_has_entry(app: &App) -> bool {
    let scope = app.shared.scope.lock();
    scope.rules().iter().any(|r| r.include) || scope.advanced_rules().iter().any(|r| r.include)
}

fn stop_out_of_scope_logging(app: &App) {
    let mut edits = webprobe_core::net::incoming_request_edits(&app.shared);
    edits.disable_out_of_scope_logging = true;
    webprobe_core::net::set_incoming_request_edits(&app.shared, edits);
}

/// "Proxy history logging": the scope went from no include entry to one.
pub(crate) fn scope_first_entry(app: &mut App, ctx: &egui::Context, choice: ScopeLogging) {
    let ask = egui::Id::unique("confirm_stop_out_of_scope_logging");
    let has = scope_has_entry(app);
    let had = app.shell.scope_had_entry.replace(has);
    if had == Some(false)
        && has
        && !webprobe_core::net::incoming_request_edits(&app.shared).disable_out_of_scope_logging
    {
        match choice {
            ScopeLogging::Stop => stop_out_of_scope_logging(app),
            ScopeLogging::Ask => crate::confirm::open(ctx, ask),
            ScopeLogging::DoNothing => {}
        }
    }
    if crate::confirm::show(ctx, ask, || {
        crate::confirm::Confirm {
        title: "Proxy history logging".to_string(),
        question: "You added an item to the target scope. Stop sending out-of-scope items to Proxy history and live tasks?".to_string(),
        detail: "Settings > Tools > Proxy changes this later.".to_string(),
        action: "Stop logging".to_string(),
    }
    }) {
        stop_out_of_scope_logging(app);
    }
}

/// Settings > Tools > Proxy: message display, history logging and the
/// interception state at start (all user settings).
pub(crate) fn proxy_user_settings(ui: &mut Ui) {
    edit_prefs(|p| {
        heading(ui, "Default Proxy history message display");
        for (label, original) in [
            ("HTTP requests", &mut p.original_requests),
            ("HTTP responses", &mut p.original_responses),
        ] {
            ui.horizontal(|ui| {
                dim(ui, label);
                ui.radio_value(original, true, "Original");
                ui.radio_value(original, false, "Auto-modified");
            });
        }
        heading(ui, "Proxy history logging");
        dim(ui, "When the target scope gets its first entry:");
        for (value, label) in [
            (ScopeLogging::Stop, "Stop logging out-of-scope items"),
            (ScopeLogging::Ask, "Ask me what to do each time"),
            (ScopeLogging::DoNothing, "Do nothing"),
        ] {
            ui.radio_value(&mut p.scope_logging, value, label);
        }
        heading(ui, "Default Proxy interception state");
        for (value, label) in [
            (
                InterceptAtStart::Restore,
                "Restore the setting that was selected when WebProbe closed",
            ),
            (InterceptAtStart::Enable, "Enable interception"),
            (InterceptAtStart::Disable, "Disable interception"),
        ] {
            ui.radio_value(&mut p.intercept_at_start, value, label);
        }
    });
}

/// Settings > Tools > Intruder: side panel, payload placement and new tabs.
pub(crate) fn intruder_settings(ui: &mut Ui) {
    edit_prefs(|p| {
        heading(ui, "Default Intruder side panel layout");
        ui.radio_value(
            &mut p.intruder_panel_collapsed,
            false,
            "Auto-expanded when there is enough space",
        );
        ui.radio_value(&mut p.intruder_panel_collapsed, true, "Always collapsed");
        heading(ui, "Automatic payload placement");
        ui.radio_value(
            &mut p.intruder_append_payloads,
            false,
            "Replace base parameter value",
        );
        ui.radio_value(
            &mut p.intruder_append_payloads,
            true,
            "Append to base parameter value",
        );
        heading(ui, "New tab configuration");
        for (value, label) in [
            (NewIntruderTab::Default, "Use default attack configuration"),
            (
                NewIntruderTab::CopyFirst,
                "Copy configuration from first tab",
            ),
            (NewIntruderTab::CopyLast, "Copy configuration from last tab"),
        ] {
            ui.radio_value(&mut p.intruder_new_tab, value, label);
        }
    });
}

/// The rest of Settings > Tools > Repeater: connections, redirections, the
/// default tab group and the tab view.
pub(crate) fn repeater_settings(app: &mut App, ui: &mut Ui) {
    heading(ui, "Connections");
    ui.checkbox(&mut app.rops.reuse_h1, "HTTP/1 connection reuse");
    ui.checkbox(&mut app.rops.reuse_h2, "HTTP/2 connection reuse");
    heading(ui, "Redirects");
    ui.horizontal(|ui| {
        dim(ui, "Follow redirects:");
        for m in crate::repeater_ops::FollowMode::ALL {
            ui.radio_value(&mut app.rops.follow, m, m.label());
        }
    });
    ui.checkbox(
        &mut app.rops.process_cookies,
        "Process cookies in redirects",
    );
    ui.checkbox(
        &mut app.rops.enforce_protocol_in_redirections,
        "Use selected protocol for cross-domain redirects",
    );
    heading(ui, "Conversion tags");
    crate::conversion_tags_ui::switch(app, ui, webprobe_core::conversion_tags::TagTool::Repeater);
    heading(ui, "Default tab group");
    let current = tool_settings::get(&app.shared).default_tab_group;
    let mut chosen = current.clone();
    let none = "Ungrouped";
    egui::ComboBox::from_id_salt("repeater_default_group")
        .selected_text(if chosen.is_empty() { none } else { &chosen })
        .show_ui(ui, |ui| {
            ui.selectable_value(&mut chosen, String::new(), none);
            for g in &app.repeater.groups.groups {
                ui.selectable_value(&mut chosen, g.name.clone(), g.name.as_str());
            }
        });
    if chosen != current {
        edit_project(app, |s| s.default_tab_group = chosen);
    }
    heading(ui, "Tab view");
    ui.radio_value(&mut app.rops.tab_view, TabView::Scrolling, "Scrolling view");
    ui.radio_value(&mut app.rops.tab_view, TabView::Wrapped, "Wrapped view");
}

/// Settings > Tools > Sequencer: live capture and the length deviation.
pub(crate) fn sequencer_live_capture(app: &mut App, ui: &mut Ui) {
    let mut ignore = app.sequencer.ignore_abnormal;
    edit_project(app, |s| {
        heading(ui, "Live capture");
        ui.horizontal(|ui| {
            dim(ui, "Number of threads:");
            ui.add(
                egui::DragValue::new(&mut s.capture_threads)
                    .range(1..=tool_settings::MAX_CAPTURE_THREADS),
            );
        });
        ui.horizontal(|ui| {
            dim(ui, "Throttle between requests (milliseconds):");
            ui.add(
                egui::DragValue::new(&mut s.capture_throttle_ms)
                    .range(0..=tool_settings::MAX_CAPTURE_THROTTLE_MS),
            );
        });
        ui.horizontal(|ui| {
            ui.checkbox(&mut ignore, "Ignore tokens whose length deviates by");
            ui.add(
                egui::DragValue::new(&mut s.max_length_deviation)
                    .range(0..=tool_settings::MAX_LENGTH_DEVIATION),
            );
            dim(ui, "characters");
        });
    });
    app.sequencer.ignore_abnormal = ignore;
}

/// Settings > Tools > Comparer.
pub(crate) fn comparer_settings(ui: &mut Ui) {
    edit_prefs(|p| {
        heading(ui, "Sync Comparer results view");
        ui.checkbox(
            &mut p.comparer_sync_views,
            "Sync views in new Comparer results windows",
        );
    });
}

/// "New task auto-start" on Settings > Project > Tasks.
pub(crate) fn new_task_auto_start(app: &App, ui: &mut Ui) {
    edit_project(app, |s| {
        heading(ui, "New task auto-start");
        ui.radio_value(&mut s.pause_new_tasks, true, "Pause tasks");
        ui.radio_value(&mut s.pause_new_tasks, false, "Start tasks");
    });
}

/// The folder kept beside `ui.json`.
fn beside_prefs(name: &str) -> PathBuf {
    ui_prefs::config_path()
        .parent()
        .map_or_else(|| PathBuf::from(name), |dir| dir.join(name))
}

/// The embedded browser's user settings, folders filled in.
pub(crate) fn browser_user_options() -> BrowserUserOptions {
    let p = ui_prefs::with(|p| p.tools.clone());
    let folder = |chosen: &str, name: &str| {
        if chosen.trim().is_empty() {
            beside_prefs(name).display().to_string()
        } else {
            chosen.trim().to_string()
        }
    };
    BrowserUserOptions {
        store_data: p.browser_store_data,
        data_folder: folder(&p.browser_data_folder, "browser-data"),
        log_communication: p.browser_log,
        log_folder: folder(&p.browser_log_folder, "browser-logs"),
    }
}

fn folder_field(
    ui: &mut Ui,
    id: &str,
    label: &str,
    chosen: &str,
    fallback: &str,
    put: fn(&mut ToolPrefs, String),
) {
    dim(ui, label);
    let hint = beside_prefs(fallback).display().to_string();
    let field = |ui: &mut Ui, folder: &mut String| {
        let mode = crate::file_chooser::Mode::Open;
        crate::file_chooser::path_field(ui, id, folder, &hint, 420.0, mode);
    };
    settled(ui, id, &chosen.to_string(), field, move |chosen| {
        // Choosing one of a folder's files selects the folder.
        let path = std::path::Path::new(chosen.trim());
        let folder = path.parent().filter(|_| path.is_file());
        let folder = folder.map(|d| d.to_string_lossy().into_owned());
        ui_prefs::update(|p| put(&mut p.tools, folder.unwrap_or(chosen)));
    });
}

/// "Clear all": delete what the browser stored, after a second click.
fn clear_browser_data(ui: &mut Ui) {
    let id = egui::Id::unique("clear_browser_data");
    let folder = browser_user_options().data_folder;
    // The folder that was asked about: another one is asked about again.
    let asked = ui.data(|d| d.get_temp::<String>(id));
    if asked.as_ref() != Some(&folder) {
        let button = ui.button("Clear all");
        if (button.on_hover_text("Delete the stored cookies, history, site data and cache"))
            .clicked()
        {
            ui.data_mut(|d| d.insert_temp(id, folder));
        }
        return;
    }
    dim(
        ui,
        &format!("Delete the cookies, history, site data and cache in {folder}?"),
    );
    ui.horizontal(|ui| {
        let delete = ui.button("Delete").clicked();
        if delete || ui.button("Cancel").clicked() {
            ui.data_mut(|d| d.remove::<String>(id));
        }
        if delete {
            // A profile can be hundreds of megabytes in thousands of files.
            webprobe_core::util::spawn_contained("clear-browser-data", move || {
                use crate::feedback::{Level, toast};
                match crate::browser_launch::clear_stored_data(std::path::Path::new(&folder)) {
                    Ok(true) => toast(Level::Success, "The browser data was deleted".to_string()),
                    Ok(false) => toast(Level::Info, "No browser data is stored".to_string()),
                    Err(why) => toast(
                        Level::Warn,
                        format!("The browser data in {folder} was not deleted: {why}"),
                    ),
                }
            });
        }
    });
}

/// Settings > Tools > Embedded browser.
pub(crate) fn browser_settings(app: &mut App, ui: &mut Ui) {
    dim(ui, "Takes effect for the next browser WebProbe starts.");
    edit_prefs(|p| {
        heading(ui, "Browser data");
        ui.checkbox(&mut p.browser_store_data, "Store browser data");
        ui.add_enabled_ui(p.browser_store_data, |ui| {
            folder_field(
                ui,
                "browser_data_folder",
                "Browser data folder (we recommend using a dedicated folder)",
                &p.browser_data_folder,
                "browser-data",
                |p, folder| p.browser_data_folder = folder,
            );
        });
    });
    clear_browser_data(ui);
    edit_project(app, |s| {
        heading(ui, "Browser running");
        ui.checkbox(
            &mut s.browser_without_sandbox,
            "Allow the browser to run without a sandbox",
        );
        let mut gpu = !s.browser_disable_gpu;
        if ui
            .checkbox(&mut gpu, "Use the GPU")
            .on_hover_text("For the browser window. The crawl, DOM and screenshot browsers have no window and never use it.")
            .changed()
        {
            s.browser_disable_gpu = !gpu;
        }
    });
    edit_prefs(|p| {
        heading(ui, "Browser logging");
        ui.checkbox(&mut p.browser_log, "Log browser communication")
            .on_hover_text("Chromium's network log, one file per start");
        ui.add_enabled_ui(p.browser_log, |ui| {
            folder_field(
                ui,
                "browser_log_folder",
                "Log folder",
                &p.browser_log_folder,
                "browser-logs",
                |p, folder| p.browser_log_folder = folder,
            );
        });
    });
}

/// WebProbe's own key in `user_options.misc`: Burp's names for these are not
/// known.
const USER_KEY: &str = "webprobe_tools";

/// Put the tools' user settings into exported user options.
pub(crate) fn add_user_options(json: &mut Value, prefs: &ToolPrefs) {
    let Some(user) = json.get_mut("user_options").and_then(Value::as_object_mut) else {
        return;
    };
    let misc = user
        .entry("misc")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(misc) = misc.as_object_mut() else {
        return;
    };
    let mut value = serde_json::to_value(prefs).unwrap_or_default();
    if let Some(map) = value.as_object_mut() {
        // What was on screen at the last close is state, not a setting.
        map.remove("last_intercept");
    }
    misc.insert(USER_KEY.to_string(), value);
}

/// The user settings `json` names, over `current`: absent keys keep their
/// value. None when the file has none.
pub(crate) fn user_options_from(
    json: &Value,
    current: &ToolPrefs,
    notes: &mut Vec<String>,
) -> Option<ToolPrefs> {
    let section = json.pointer(&format!("/user_options/misc/{USER_KEY}"))?;
    let mut merged = serde_json::to_value(current).unwrap_or_default();
    let (Some(into), Some(from)) = (merged.as_object_mut(), section.as_object()) else {
        notes.push(format!(
            "user_options.misc.{USER_KEY} is not an object; ignored"
        ));
        return None;
    };
    for (key, value) in from {
        into.insert(key.clone(), value.clone());
    }
    match serde_json::from_value(merged) {
        Ok(prefs) => Some(prefs),
        Err(e) => {
            notes.push(format!("user_options.misc.{USER_KEY}: {e}; ignored"));
            None
        }
    }
}

/// "Load user options": take the file's tool settings into force and save.
pub(crate) fn load_user_options(app: &mut App, json: &Value, notes: &mut Vec<String>) {
    let current = ui_prefs::with(|p| p.tools.clone());
    if let Some(prefs) = user_options_from(json, &current, notes) {
        app.rops.tab_view = if prefs.repeater_scrolling_tabs {
            TabView::Scrolling
        } else {
            TabView::Wrapped
        };
        ui_prefs::update(|p| p.tools = prefs);
    }
}

/// Token count, shortest and longest length of a manual load: one token a
/// line, blank lines left out.
pub(crate) fn token_summary(text: &str) -> (usize, usize, usize) {
    let lengths = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| webprobe_core::byte_text::to_bytes(l).len());
    let (mut count, mut shortest, mut longest) = (0, usize::MAX, 0);
    for n in lengths {
        count += 1;
        shortest = shortest.min(n);
        longest = longest.max(n);
    }
    (count, if count == 0 { 0 } else { shortest }, longest)
}

/// The summary under the manual load box, worked out only when the text
/// changes.
pub(crate) fn manual_load_summary(ui: &mut Ui, text: &str) {
    type Kept = Arc<(String, (usize, usize, usize))>;
    let id = egui::Id::unique("sequencer_manual_summary");
    let kept: Option<Kept> = ui.data(|d| d.get_temp(id));
    let kept = match kept {
        Some(k) if k.0 == text => k,
        _ => {
            let fresh: Kept = Arc::new((text.to_string(), token_summary(text)));
            ui.data_mut(|d| d.insert_temp(id, fresh.clone()));
            fresh
        }
    };
    let (count, shortest, longest) = kept.1;
    for (label, value) in [
        ("Tokens loaded", count),
        ("Shortest", shortest),
        ("Longest", longest),
    ] {
        dim(ui, &format!("{label}: {value}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_manual_load_summary_counts_tokens_and_their_lengths() {
        assert_eq!(token_summary("abc\n\n  de \nfghij\n"), (3, 2, 5));
        assert_eq!(token_summary("\n"), (0, 0, 0));
        // #1878: a byte that is not text counts as one.
        let latin1 = webprobe_core::byte_text::from_wire(b"caf\xe9\n");
        assert_eq!(token_summary(&latin1), (1, 4, 4));
    }

    #[test]
    fn user_settings_round_trip_through_user_options() {
        let want = ToolPrefs {
            intercept_at_start: InterceptAtStart::Restore,
            original_requests: true,
            original_responses: true,
            scope_logging: ScopeLogging::Stop,
            intruder_new_tab: NewIntruderTab::CopyLast,
            intruder_append_payloads: true,
            intruder_panel_collapsed: true,
            repeater_scrolling_tabs: true,
            comparer_sync_views: true,
            browser_store_data: true,
            browser_data_folder: "/tmp/browser-data".into(),
            browser_log: true,
            browser_log_folder: "/tmp/browser-logs".into(),
            dom_invader: true,
            dom_invader_canary: "canary-1".into(),
            dom_invader_clobbering: true,
            last_intercept: false,
        };
        let mut json = serde_json::json!({"user_options": {}});
        add_user_options(&mut json, &want);
        let mut notes = Vec::new();
        assert_eq!(
            user_options_from(&json, &ToolPrefs::default(), &mut notes),
            Some(want)
        );
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(
            user_options_from(
                &serde_json::json!({"user_options": {}}),
                &ToolPrefs::default(),
                &mut notes
            ),
            None
        );
    }

    #[test]
    fn interception_at_start_follows_the_choice() {
        let mut p = ToolPrefs {
            last_intercept: true,
            ..Default::default()
        };
        assert!(!p.intercepts_at_start());
        p.intercept_at_start = InterceptAtStart::Restore;
        assert!(p.intercepts_at_start());
        p.intercept_at_start = InterceptAtStart::Enable;
        p.last_intercept = false;
        assert!(p.intercepts_at_start());
    }

    #[test]
    fn the_scopes_first_entry_stops_out_of_scope_logging_when_told_to() {
        let logging_off = |choice| {
            let mut app = App::new(webprobe_core::net::Shared::in_memory());
            let ctx = egui::Context::default();
            scope_first_entry(&mut app, &ctx, choice);
            app.shared
                .scope
                .lock()
                .push(webprobe_core::net::ScopeRule::include("h.test", false));
            scope_first_entry(&mut app, &ctx, choice);
            webprobe_core::net::incoming_request_edits(&app.shared).disable_out_of_scope_logging
        };
        assert!(logging_off(ScopeLogging::Stop));
        assert!(!logging_off(ScopeLogging::DoNothing));
    }
}
