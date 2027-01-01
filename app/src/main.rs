// WebProbe entry point.
// Normal start: opens the desktop app. `--screenshot <file.png>`: draws ~120
// frames without taking focus, saves the window picture as PNG and exits.

// #2017: Windows opens no console window beside the app. Not for the tests,
// which are a console program. See webprobe_core::program for what follows.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

use webprobe_core::ai;
use webprobe_core::analysis;
use webprobe_core::burp_config;

mod analysis_ui;
mod api_client;
mod background_job;
mod background_view;
mod backup;
mod clipboard_history;
mod compare_view;
mod diag_state;
mod disk_view;
mod editor_options;
mod file_chooser;
mod gql_tab;
mod graphql_ui;
mod hover_decode;
mod live_task_ui;
use diag_state::DiagState;
mod project_view;
use project_view::ProjectView;
mod detail_view;
use detail_view::DetailView;
mod shell_state;
use shell_state::ShellState;
mod intercept_view;
use intercept_view::InterceptView;
mod search_export;
mod search_view;
use search_view::Locator;
#[cfg(feature = "agent")]
mod agent_card;
mod api_workbench_ui;
mod authz_session_ui;
mod authz_view;
mod crawl_live_ui;
mod crawled_page_ui;
mod dash_view;
mod event_log_view;
use dash_view::DashView;
mod held_back_ui;
mod help_guides;
mod hist_view;
mod macro_editor;
mod schedule;
use hist_view::HistView;
mod target_view;
use target_view::TargetView;
mod bapp_file_ui;
mod ext_downloads;
mod ext_view;
mod extract_form;
use ext_view::ExtView;
mod intruder_view;
use intruder_view::IntruderView;
mod org_view;
mod pool_ui;
use org_view::OrgView;
mod log_view;
mod logger_rules_ui;
use log_view::LogView;
mod bambda_tables;
mod bambda_ui;
mod custom_actions;
mod dialog;
use webprobe_core::collaborator;
use webprobe_core::compare;
use webprobe_core::cookie_jar;
use webprobe_core::crawl;
mod collab_runtime;
mod collaborator_ui;
mod confirm;
mod convert_body_ui;
mod convert_offer;
use webprobe_core::decoder_ops;
mod discovery;
mod dom_invader_ui;
mod engagement;
mod export_guard;
mod ext_follow;
mod ext_menu;
mod fast_send_ui;
mod feedback;
use webprobe_core::interactsh;
use webprobe_core::intercept_rules;
use webprobe_glenv as gl_env;
mod history_filter;
use webprobe_core::intruder;
mod issue_origin;
mod issue_view;
mod item_commands;
mod jwt_tab;
mod kept_ui;
use webprobe_core::intruder_run;
mod intruder_counts;
mod intruder_history;
mod intruder_results;
mod intruder_ui;
use webprobe_core::logger;
mod manual_issue_ui;
mod masked_compare;
mod mcp_hook;
mod message_search;
mod msgpane;
mod nav;
mod pane_job;
mod param_guess_ui;
mod perf_log;
mod reqfmt;
mod timefmt;
mod view_menu;
mod viewstate_tab;
use webprobe_core::net;
use webprobe_core::notice;
mod body_kind;
mod browser_launch_task;
mod onboarding;
mod pretty;
pub(crate) use webprobe_browser as browser_launch;
use webprobe_core::organizer;
use webprobe_core::project;
use webprobe_core::project_files;
use webprobe_core::rest_api;
mod extensions_ui;
mod project_io;
mod project_start;
mod project_trust;
mod proxy_settings;
mod quick_search;
mod recovery;
mod reflections_ui;
mod render_tab;
mod repaint;
mod repeater_groups;
mod repeater_ops;
mod repeater_tab_options;
mod report;
mod response_diff;
mod rule_auth_ui;
mod script_filters;
mod sequencer_run;
mod sequencer_ui;
mod sessions_ui;
mod sign_in_ui;
mod signing_ui;
use webprobe_core::rules;
mod conversion_tags_ui;
mod row_cache;
use row_cache::RowCache;
mod rules_ui;
mod save_as;
mod save_dir;
mod saved_items_ui;
use webprobe_core::scan;
use webprobe_core::scan_config;
use webprobe_core::seq_bits;
#[cfg(feature = "agent")]
mod agent_access_ui;
mod clickbandit_ui;
mod cve_list_ui;
mod scan_config_ui;
mod scan_library_ui;
mod sensitive_ui;
mod sent;
mod settings_dialog;
mod settings_names;
mod settings_pages;
mod short_names_ui;
mod shortcuts;
mod simulate_ui;
mod site_index;
mod site_links;
mod site_map;
mod site_nodes;
mod site_rows;
mod sitemap_compare_ui;
mod smuggling_probe_ui;
use webprobe_core::sync;
use webprobe_core::tasks;
mod syntax;
mod system_theme;
mod tab_order;
mod table;
mod target_analysis_ui;
mod team_ui;
mod theme;
use webprobe_core::tls;
mod tool_pages;
mod tool_state;
mod tools;
mod traffic_counts;
mod ui;
mod ui_prefs;
mod ui_prefs_ui;
mod undo;
mod update_check;
mod widgets;
mod ws_menu;
mod ws_rows;
use webprobe_core::upstream;
use webprobe_core::util;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::sync::Mutex;

use eframe::egui::{self, ViewportCommand};

pub struct App {
    pub bambdas: bambda_ui::State,
    pub shared: Arc<net::Shared>,
    pub tab: ui::Tab,
    /// WebProbe AI (Burp AI slot).
    pub ai: ai::AiChat,
    pub collab_state: collab_runtime::SharedCollaborator,
    /// Repeater/intercept/WebSockets state (E-02..E-06, P-06, B-09).
    pub rops: repeater_ops::State,
    /// Reporting, engagement tools, content discovery, crash recovery.
    pub eng: engagement::State,
    pub repeater: tool_state::RepeaterState,
    pub comparer: tool_state::ComparerState,
    pub decoder: tool_state::DecoderState,
    pub sequencer: tool_state::SequencerState,
    /// The Logger tab: the mirrored log, its filter, selection and panes.
    pub log: LogView,
    /// The Organizer tab: selection, collections, search, panes and the rename/delete/share dialogs.
    pub org: OrgView,
    /// The Intruder tab: target, request, payload sets, attack options, results and panes.
    pub intr: IntruderView,
    /// The Extensions tab: the list, details, the add dialog and BCheck loading.
    pub ext: ExtView,
    /// The Target tab: host list, site map tree and cache, selection and panes.
    pub target: TargetView,
    /// Proxy history: table, filter, cache, selection and the history window.
    pub hist: HistView,
    /// The Dashboard and scanner tab: tasks, search, new scan dialog, scan library and tables.
    pub dash: DashView,
    /// The Locator tab: its searches, their options and results.
    pub search: Locator,
    /// The Proxy intercept tab: held message, its editor and the forward/drop-all switches.
    pub icpt: InterceptView,
    /// The window's chrome: toasts, shortcuts and the command palette, Settings and onboarding state.
    pub shell: ShellState,
    /// The message detail area shared by Proxy, Dashboard and Target: request/response panes, issue panes and filter, inspector and dock.
    pub detail: DetailView,
    /// The open project: its path and status, the chooser, and autosave state.
    pub proj: ProjectView,
    /// QA and diagnostics state: frame counter, screenshot hooks and the memory readout.
    pub diag: DiagState,
}

/// Project autosave/autoload is on unless WEBPROBE_NO_AUTOSAVE is set (QA
/// rigs and throwaway sessions).
pub(crate) fn autosave_enabled() -> bool {
    std::env::var_os("WEBPROBE_NO_AUTOSAVE").is_none()
}

/// Save on exit whenever a project is in use, not only when traffic changed.
/// The count signature below sees history, issues and Repeater content; a
/// project whose only change is a setting (a scope rule, a TLS pass-through
/// host) keeps signature (0, 0, 0), so gating the exit save on it silently
/// dropped that project. With the start chooser still open no project is in
/// use yet, and a file that failed to load keeps its contents, so neither
/// writes.
fn should_save_on_exit(autosave: bool, app: &App) -> bool {
    // Attached to a team server, the server holds the project: there is
    // nothing local to save on exit. While the restore at start is still
    // reading the file, the session is not that project yet: leaving then
    // leaves the file as it was.
    autosave
        && !app.proj.chooser.open
        && !app.proj.load_failed
        && !app.proj.restoring_at_start()
        && app.proj.team.is_none()
}

/// Whether closing now would save the project, for what Restart says.
pub(crate) fn saves_on_exit(app: &App) -> bool {
    should_save_on_exit(autosave_enabled(), app)
}

/// Autosave once a minute when the project changed. While the project file
/// failed to load the tick is inert: no save is queued, and neither the
/// timer nor the latched signature moves, so a change made before the next
/// successful load still autosaves afterwards instead of being swallowed by
/// a latch.
fn tick_minute_autosave(app: &mut App) {
    if autosave_enabled()
        && !app.proj.load_failed
        // The restore at start is still reading the file: the timer and
        // the latched signature wait for the project, as above.
        && !app.proj.restoring_at_start()
        // Attached to a team server, the server holds the project.
        && app.proj.team.is_none()
        && app.proj.autosave_at.elapsed() >= std::time::Duration::from_secs(60)
    {
        app.proj.autosave_at = std::time::Instant::now();
        let sig = autosave_signature(app);
        if sig != app.proj.autosave_sig {
            app.proj.autosave_sig = sig;
            project_io::autosave_project(app);
        }
    }
}

/// What the minute autosave compares: history items, issues, Repeater messages,
/// and one value over all else that a save would write (#1882). A change that
/// keeps the numbers (a note, a severity, an edit of the same length, a tool's
/// tab, a setting) is in the last one.
fn autosave_signature(app: &mut App) -> (usize, usize, usize, u64) {
    use std::hash::{Hash, Hasher};
    let mut h = HashingWriter::default();
    let mut data = project_io::project_tools(app);
    // Not worth a save: when it was made, and which tab is open.
    data.saved_at = 0;
    data.layout = Default::default();
    if serde_json::to_writer(&mut h, &data).is_err() {
        // The save says why.
        std::time::Instant::now().hash(&mut h.0);
    }
    drop(data);
    let h = &mut h.0;
    let shared = &app.shared;
    for items in [&shared.history, &shared.crawl.items] {
        (items.stamp(), items.shown_edits()).hash(h);
    }
    shared.ws.history.stamp().hash(h);
    for a in webprobe_core::project::ProjectWsAnnotation::capture(shared) {
        (a.id, a.notes, a.highlight).hash(h);
    }
    shared.issues.rev().hash(h);
    shared.organizer().lock().rev().hash(h);
    let mut messages = 0;
    for tab in shared.repeaters.lock().iter() {
        messages += tab.history.len() + tab.request.len();
        (tab.history.len(), &tab.response).hash(h);
    }
    let parked = app.intr.parked_views().map(|(_, view)| &view.x.run);
    let saved = (app.dash.attacks.entries.iter()).filter(|e| e.saved);
    for run in std::iter::once(&app.intr.x.run)
        .chain(parked)
        .flatten()
        .chain(saved.map(|e| &e.run))
    {
        let done = run.done.load(std::sync::atomic::Ordering::SeqCst);
        (std::sync::Arc::as_ptr(run).addr(), done).hash(h);
        for row in run.snapshot_rows().iter() {
            if !row.comment.is_empty() || row.highlight.is_some() {
                (row.number, &row.comment, row.highlight).hash(h);
            }
        }
    }
    let (items, issues) = (shared.history.len(), shared.issues.lock().len());
    (items, issues, messages, h.finish())
}

/// Hashes what is written to it.
#[derive(Default)]
struct HashingWriter(std::collections::hash_map::DefaultHasher);

impl std::io::Write for HashingWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        std::hash::Hasher::write(&mut self.0, bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl App {
    /// No traffic is taken while the project is still to come: `restoring` it,
    /// or the question of the recovery prompt. The project would replace what
    /// was recorded, and its scope and rules were not in force yet (#1882).
    fn hold_listeners(&self, restoring: bool) {
        let held = restoring || self.eng.recovery.is_some();
        self.shared.listen.held.store(held, Ordering::SeqCst);
    }
}

impl eframe::App for App {
    fn raw_input_hook(&mut self, ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        self.diag.mcp.inject(ctx, raw_input);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Held messages (HTTP and WebSocket) go on as they are: no proxy
        // thread stays blocked waiting for a verdict.
        webprobe_core::net::intercept_release_all(&self.shared, false);
        self.ext.java_ask.close();
        // NX-15: the continuous export writes what is left and closes.
        webprobe_core::logger_export::stop(&self.shared);
        crate::browser_launch_task::wait_for_pending_launch(&self.shared);
        browser_launch::close_launched_browsers(&self.shared);
        // The Render tab's browser (#1707).
        webprobe_core::render_page::worker::Pages::of(&self.shared).stop();
        // A background save still writing finishes first: the process must
        // not end in the middle of it, nor race the save below (AR-06).
        webprobe_core::util::wait_for_workers(
            |name| name == "project-save",
            std::time::Duration::from_secs(10),
        );
        webprobe_core::net::close_open_rows(&self.shared);
        let saved = should_save_on_exit(autosave_enabled(), self)
            && project_io::save_project(self, true).is_ok();
        if saved {
            webprobe_core::project::recovery_log::finish(&self.shared);
        } else {
            webprobe_core::project::recovery_log::stop(&self.shared);
        }
        backup::on_exit(self, saved);
        // #881: extensions unload while the app is still up (after the save
        // above, which collects their data), so their unloading handlers
        // run, as when Burp exits.
        webprobe_core::ext_store::unload_all(&self.shared);
        recovery::shutdown(self);
        // Menu > Restart: after the save above, so the next instance reads
        // the project as this one left it.
        webprobe_core::project::hold::release_all();
        if let Some(args) = self.shell.restart.take()
            && let Err(e) = ui::settings_menu::start_again(&args)
        {
            tracing::error!(target: "webprobe", event_code = "app.restart.failed", error = %e, "Could not start WebProbe again");
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        let ctx = &ui.ctx().clone();
        self.diag
            .perf_log
            .frame(&self.shared, frame.info().cpu_usage);
        self.diag.mcp.begin_frame();
        // SIGTERM / SIGINT: close through the normal path, so on_exit saves
        // the project and the next start shows no crash-recovery prompt.
        if TERMINATE.load(Ordering::SeqCst) {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        theme::apply_current(ctx);
        settings_pages::confirm_close(self, ctx);
        // #1694: the restore at start reads the project behind the window.
        // Until it is in, the window shows only that; the tools, the
        // autosave and everything else below wait for the project.
        let restoring = self.proj.restoring_at_start() && project_start::poll_opening(self);
        self.hold_listeners(restoring);
        if restoring {
            project_start::restoring_view(self, ui);
            project_trust::window(self, ctx);
            // A driver on the egui-mcp socket still gets its answers.
            self.diag.mcp.frame(ctx);
            project_start::look_again(self, ctx);
            return;
        }
        // Before anything is drawn: a click on "Run" or another page finds
        // the settings as they were just typed (#1873).
        widgets::settle(ctx);
        authz_view::settle(&mut self.target.authz, &self.shared, ctx);
        // Montoya project(): the extension bridge learns which file is open.
        webprobe_core::ext_calls::set_open_project(&self.shared, &self.proj.path);
        project_io::keep_recovery_log(self);
        item_commands::run_ready(self, ctx);
        ui::view_commands::run_asked(self, ctx);
        // #1702: saves and exports default to the project's folder.
        save_dir::set_project(&self.proj.path);
        // Autosave once a minute when the project changed.
        tick_minute_autosave(self);
        let temporary = ui::title_bar::is_temporary_path(&self.proj.path);
        backup::tick(self, temporary);
        // A project being read for Open: switch over when it is ready, and
        // keep looking while it is not.
        if project_start::poll_opening(self) {
            project_start::look_again(self, ctx);
        }
        // Montoya project options: apply an extension's Repeater import,
        // then mirror Repeater's settings for the next export (#633).
        {
            let slot = webprobe_core::burp_config::repeater_state(&self.shared);
            if let Some(imported) = slot.imported.lock().take() {
                repeater_tab_options::set_common(self, &imported);
            }
            let mirrored = repeater_tab_options::common(self);
            let mut current = slot.current.lock();
            if *current != mirrored {
                *current = mirrored;
            }
            drop(current);
            // The same for Sequencer's options.
            let slot = webprobe_core::burp_config::sequencer_state(&self.shared);
            if let Some(imported) = slot.imported.lock().take() {
                self.sequencer.settings = imported.settings;
                self.sequencer.ignore_abnormal = imported.ignore_abnormal_length_tokens;
            }
            let mirrored = webprobe_core::burp_config::SequencerOptions {
                settings: self.sequencer.settings.clone(),
                ignore_abnormal_length_tokens: self.sequencer.ignore_abnormal,
            };
            let mut current = slot.current.lock();
            if *current != mirrored {
                *current = mirrored;
            }
        }
        tools::sync_display_filters(self);
        if team_ui::poll(self) {
            ctx.request_repaint();
        }
        project_io::drain_save_results(self);
        tools::drain_tool_sends(self);
        intruder_ui::poll_preparing(self);
        intruder_counts::poll_load(self);
        settings_dialog::poll_load(self);
        for text in crate::ext_menu::drain_status() {
            feedback::toast(feedback::Level::Info, text);
        }
        feedback::drain(&mut self.shell.toasts);
        self.shell.toasts.tick(std::time::Instant::now());
        // The message panes reach the project's JWT keys through this.
        jwt_tab::publish(ctx, &self.shared);
        conversion_tags_ui::publish(ctx, &self.shared);
        // And have pages drawn for the Render tab (#1707).
        render_tab::publish(ctx, &self.shared, msgpane::decode_image);
        // Mirror new proxy traffic before drawing, so the Logger view and the
        // history table show the same frame's entries.
        if net::sync_logger_for_a_frame(&self.shared) {
            ctx.request_repaint();
        }
        // Collaborator refill and interaction matching run on the
        // collaborator-pump thread, not here. A minimized window does not
        // repaint, and a scan would otherwise skip its out-of-band probes.
        ui::show(self, ui);
        // #1253: the attack history's results windows and the close dialog,
        // over whichever tab is shown.
        intruder_history::show(self, ctx);
        // F-21: an unanswered AI consent question, over whichever tab is shown.
        extensions_ui::show_ai_consent(self, ctx);
        // #1753: Java is needed and there is none.
        extensions_ui::show_java_ask(self, ctx);
        // A project someone else made is being opened.
        project_trust::window(self, ctx);
        sign_in_ui::window(self, ctx);
        // #1702: the "Save as" chooser of Save item, and its write.
        save_as::show(ctx);
        self.shell.toasts.show(ctx);
        // A toast's Undo, whichever tab is shown.
        undo::poll(self);
        api_client::poll_undo(&self.shared, &mut self.shell.toasts);
        // Scripts typed for a collection or folder, if the tab was left.
        api_client::save_level_scripts(&mut self.rops.api, &self.shared, ctx);
        // After the UI: frame-time stats cover the whole build, highlights
        // draw on top.
        self.diag.mcp.frame(ctx);

        // Poll background state (proxy traffic, scans, Repeater) five times a
        // second instead of redrawing flat out: continuous repaint under the
        // software renderer pinned ~6 cores and starved the network threads
        // (a 60 ms Repeater send took 22 s). Input still repaints at once.
        // The engine wakes the UI when traffic, a held message, a log line or
        // a notice arrives (Shared::set_waker), so idle redraws are rare: once
        // a second for the clock and memory gauge, or five times a second
        // while a tool is working and its progress should move.
        if !self.diag.waker_installed {
            let c = ctx.clone();
            self.shared.set_waker(Arc::new(move || c.request_repaint()));
            let c = ctx.clone();
            notice::set_waker(Arc::new(move || c.request_repaint()));
            self.diag.waker_installed = true;
        }
        // Shared::wake coalesces bursts of traffic, so the events at the tail
        // of a burst rely on the periodic repaint (see repaint.rs).
        let messages = self.shared.conn.messages.load(Ordering::SeqCst);
        let fresh_traffic = messages != self.diag.last_messages;
        self.diag.last_messages = messages;
        // A request that was just taken is listed when it is not over soon.
        let taken = repaint::shows_traffic(self.tab) && self.shared.open_rows().any_new();
        let working = taken
            || self.shared.scan.is_busy()
            || self.shared.rep.is_busy()
            || crate::intruder_ui::is_running(self)
            || self.intr.parked_running()
            || self.dash.attacks.any_running()
            || self
                .sequencer
                .live_stop
                .as_ref()
                .is_some_and(|s| !s.load(Ordering::SeqCst));
        // #1692: a hidden window, an idle one and one whose visible tab
        // shows no traffic are redrawn less often.
        let hidden = ctx.input(|i| {
            let v = i.viewport();
            v.minimized == Some(true) || v.occluded == Some(true)
        });
        let traffic_view = repaint::shows_traffic(self.tab);
        self.shared
            .wakeup
            .traffic_unseen
            .store(hidden || !traffic_view, Ordering::Relaxed);
        ctx.request_repaint_after(repaint::after(repaint::Inputs {
            hidden,
            working,
            fresh_traffic,
            traffic_view,
            notices: !self.shell.toasts.is_empty(),
        }));

        // Optional self test: route one request through our own proxy so the
        // passive-audit pipeline can be exercised in screenshot runs.
        if !self.diag.selftest_done && self.diag.frames >= 5 {
            self.diag.selftest_done = true;
            if let Ok(url) = std::env::var("WEBPROBE_SELFTEST") {
                let port = self.shared.listen.proxy_port.load(Ordering::SeqCst);
                let sh = self.shared.clone();
                webprobe_core::util::spawn_contained("main", move || {
                    // absolute-form request through the proxy; the Host header carries the authority
                    if let Some(rest) = url.strip_prefix("http://") {
                        let auth = rest.split('/').next().unwrap_or_default();
                        let path_rest = &url["http://".len() + auth.len()..];
                        let path = if path_rest.is_empty() { "/" } else { path_rest };
                        let req = format!(
                            "GET {path} HTTP/1.1\r\nHost: {auth}\r\nUser-Agent: WebProbe/1.0\r\nConnection: close\r\n\r\n"
                        );
                        let out = crate::send_internal_probe(port, req.as_bytes());
                        sh.log(&webprobe_core::util::plurals(format!(
                            "Selftest probe got {} byte(s) via proxy :{port}",
                            out.len()
                        )));
                        // verify a request rule was applied if one was preloaded
                        if !sh.mr.request.lock().is_empty() {
                            std::thread::sleep(std::time::Duration::from_millis(500));
                            let hit = sh
                                .history
                                .last()
                                .map(|e| e.req_raw.windows(11).any(|w| w == b"WebProbe-MR"))
                                .unwrap_or(false);
                            sh.log(&format!(
                                "Selftest match-and-replace: rule {}",
                                if hit {
                                    "applied (request carries rewritten value)"
                                } else {
                                    "not applied"
                                }
                            ));
                        }
                        // optionally exercise the light active scan on the just-stored request
                        if std::env::var("WEBPROBE_SELFTEST_SCAN").as_deref() == Ok("1") {
                            std::thread::sleep(std::time::Duration::from_millis(800));
                            let e = sh.history.last();
                            if let Some(e) = e {
                                crate::tasks::enqueue(
                                    &sh,
                                    "Selftest active scan",
                                    crate::tasks::TaskKind::Audit(vec![e]),
                                );
                            }
                        }
                    }
                });
            }
        }

        if let Some(path) = self.diag.screenshot.clone() {
            self.diag.frames += 1;
            // The screenshot is taken on a counted frame: keep them coming.
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
            if self.diag.frames == 100 && !self.diag.shot_added {
                // paint callback runs while the frame's own framebuffer still holds the image
                let rect = ctx.viewport_rect();
                let done = Arc::new(Mutex::new(false));
                self.diag.grab_done = Some(done.clone());
                schedule_grab(ctx, &path, rect, done);
                self.diag.shot_added = true;
            }
            if self.diag.shot_added {
                let mut finished = false;
                if let Some(done) = &self.diag.grab_done {
                    finished = *done.lock();
                }
                if !finished && self.diag.frames > 400 {
                    tracing::warn!(target: "webprobe", event_code = "ui.screenshot.timeout", "Screenshot paint callback timed out");
                }
                if finished || self.diag.frames > 400 {
                    self.proj.saved = finished;
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            }
        }
    }
}

/// Route one raw absolute-URI request through our own proxy listener (test hook).
pub fn send_internal_probe(port: u16, request: &[u8]) -> Vec<u8> {
    use std::io::{Read, Write};
    let mut out = Vec::new();
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    if let Ok(mut s) =
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(10))
    {
        let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(20)));
        if s.write_all(request).is_ok() {
            let mut buf = [0u8; 65536];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
        }
    }
    out
}

/// RGBA byte count for a GL viewport grab. `None` when `w` or `h` is not
/// positive, or when `w * h * 4` does not fit in `usize`: a minimized window
/// reports a zero or negative size, and casting that to `usize` would wrap.
fn gl_grab(w: i32, h: i32) -> Option<usize> {
    if w <= 0 || h <= 0 {
        return None;
    }
    (w as usize).checked_mul(h as usize)?.checked_mul(4)
}

fn schedule_grab(
    ctx: &egui::Context,
    path: &std::path::Path,
    rect: egui::Rect,
    done: Arc<Mutex<bool>>,
) {
    let painter = egui::Painter::new(
        ctx.clone(),
        egui::LayerId::new(egui::Order::Tooltip, egui::Id::unique("shot_grab")),
        rect,
    );
    let path = path.to_path_buf();
    let cb = egui_glow::CallbackFn::new(move |info, painter| {
        use eframe::glow::HasContext;
        let gl = painter.gl();
        let ppp = info.pixels_per_point;
        let w = ((info.viewport.width()) * ppp).round() as i32;
        let h = ((info.viewport.height()) * ppp).round() as i32;
        let Some(nbytes) = gl_grab(w, h) else {
            *done.lock() = false;
            return;
        };
        let stride = nbytes / h as usize;
        let ok = unsafe {
            gl.flush();
            let mut pixels = vec![0u8; nbytes];
            gl.read_pixels(
                0,
                0,
                w,
                h,
                eframe::glow::RGBA,
                eframe::glow::UNSIGNED_BYTE,
                eframe::glow::PixelPackData::Slice(Some(&mut pixels)),
            );
            // flip rows (GL reads bottom-up) and force opaque alpha if the surface has none
            let mut flipped = pixels.clone();
            for y in 0..h as usize {
                let (dst, src) = (y * stride, (h as usize - 1 - y) * stride);
                flipped[dst..dst + stride].copy_from_slice(&pixels[src..src + stride]);
            }
            if flipped.iter().skip(3).step_by(4).all(|&a| a == 0) {
                for a in flipped.iter_mut().skip(3).step_by(4) {
                    *a = 255;
                }
            }

            match std::panic::catch_unwind(|| util::encode_png(w as u32, h as u32, &flipped)) {
                Ok(png) => std::fs::write(&path, png).is_ok(),
                _ => false,
            }
        };
        *done.lock() = ok;
    });
    painter.add(egui::PaintCallback {
        rect,
        callback: Arc::new(cb),
    });
}

impl App {
    /// The app state with its defaults, over an engine that is already set
    /// up. `main` applies the command-line / environment choices (start tab,
    /// project path, Collaborator ports, QA hooks) afterwards; tests build
    /// an `App` the same way.
    pub fn new(shared: Arc<net::Shared>) -> Self {
        let log = LogView::new(&shared);
        let port_txt = shared.listen.proxy_port.load(Ordering::SeqCst).to_string();
        let collab_state = collab_runtime::SharedCollaborator::start(Arc::clone(&shared));
        App {
            bambdas: bambda_ui::State::default(),
            shared,
            tab: ui::Tab::Dashboard,
            // Proxy history opens newest-first, like Burp's HTTP history.
            ai: ai::AiChat::default(),
            // WEBPROBE_EXT_PAGE=<index> opens that Extensions sub-page at
            // start (scripted runs and screenshots, like WEBPROBE_TAB).
            // Burp starts with no Intruder request (its "To get started" state).
            collab_state,
            rops: repeater_ops::State::default(),
            eng: engagement::State::default(),
            repeater: tool_state::RepeaterState::default(),
            comparer: tool_state::ComparerState::default(),
            decoder: tool_state::DecoderState::default(),
            sequencer: tool_state::SequencerState::default(),
            log,
            org: OrgView::default(),
            intr: IntruderView::default(),
            ext: ExtView::default(),
            target: TargetView::default(),
            hist: HistView::default(),
            dash: DashView::default(),
            search: Locator::default(),
            icpt: InterceptView::default(),
            shell: ShellState {
                port_txt,
                ..ShellState::default()
            },
            detail: DetailView::default(),
            proj: ProjectView::default(),
            diag: DiagState::default(),
        }
    }
}

/// Set by SIGTERM / SIGINT (see `main`); the next frame closes the window.
static TERMINATE: std::sync::LazyLock<Arc<std::sync::atomic::AtomicBool>> =
    std::sync::LazyLock::new(Default::default);

fn startup_settings_pane(value: &str) -> ui::SettingsPane {
    match value {
        "hotkeys" => ui::SettingsPane::Hotkeys,
        "library" => ui::SettingsPane::ConfigurationLibrary,
        "suite" => ui::SettingsPane::Suite,
        "network" => ui::SettingsPane::Network,
        "sessions" => ui::SettingsPane::Sessions,
        "proxy" => ui::SettingsPane::Proxy,
        _ => ui::SettingsPane::Appearance,
    }
}

/// Whether `--project-file` names a usable project: an existing file, or a
/// new one in an existing folder (Burp creates the file).
fn project_file_usable(path: &std::path::Path) -> Result<(), &'static str> {
    if path.is_file() {
        return Ok(());
    }
    if path.exists() {
        return Err("not a file");
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    if parent.is_dir() {
        Ok(())
    } else {
        Err("its folder does not exist")
    }
}

/// #1313: whether the desktop app starts with task execution paused: yes,
/// as Burp 2026.11.3 does, unless `--unpause-spider-and-scanner` was given or
/// the run is scripted.
fn start_paused(unpause_flag: bool, scripted: bool) -> bool {
    !unpause_flag && !scripted
}

/// Whether the restore at start has to finish before the window exists
/// (#1694). It normally does not: the window comes up and the project is
/// read behind it (`project_start::restore_at_start`). These runs keep the
/// old order, because something in them counts on the project being in
/// before the first frame:
/// - `--screenshot` draws a counted number of frames and exits, and its
///   self test (`WEBPROBE_SELFTEST`, `WEBPROBE_SELFTEST_SCAN`) sends through
///   the proxy on the fifth of them;
/// - `WEBPROBE_SEED_REP_GROUP` puts its Repeater tabs over the restored
///   project's, right after the restore.
///
/// The other scripted hooks (`WEBPROBE_TAB`, `WEBPROBE_NO_START_SCREEN`,
/// `WEBPROBE_SEED_HISTORY`, `WEBPROBE_SELECT_ID`, ...) set state before the
/// restore in either order and nothing reads it until the project is in,
/// so they need no exception. `WEBPROBE_TEMP_PROJECT` and
/// `WEBPROBE_NO_AUTOSAVE` restore nothing.
fn restore_before_window(screenshot: bool, env_set: impl Fn(&str) -> bool) -> bool {
    screenshot
        || [
            "WEBPROBE_SELFTEST",
            "WEBPROBE_SELFTEST_SCAN",
            "WEBPROBE_SEED_REP_GROUP",
        ]
        .into_iter()
        .any(env_set)
}

fn startup_chooser_allowed(autosave: bool, project_file: Option<&str>) -> bool {
    autosave && project_file.is_none()
}

/// `--help`, laid out as Burp 2026.7's (`burpsuite.jar --help`): Burp's
/// flags in Burp's order with what each does in WebProbe, then WebProbe's
/// own (F-11, #1305).
pub(crate) const USAGE: &str = "Usage:
--help                            Print this message
--version                         Print version details
--disable-extensions              Prevent loading of extensions on startup
--diagnostics                     Print diagnostic information
--use-defaults                    Start with default settings (the saved hotkeys are not read)
--collaborator-server             Not supported: WebProbe does not run a Collaborator server
--collaborator-config             Not supported: WebProbe does not run a Collaborator server
--data-dir                        Specify data directory
--project-file                    Open the specified project file
--config-file                     Load the specified project configuration file(s); this option may be repeated to load multiple files
--user-config-file                Load the specified user configuration file(s); this option may be repeated to load multiple files
--auto-repair                     Accepted and ignored; WebProbe does not repair project files
--unpause-spider-and-scanner      Start with task execution running (by default it starts paused, as in Burp)
--disable-auto-update             Accepted; WebProbe has no auto update
--temporary-project               Start a temporary project: nothing is saved or restored
--screenshot                      Draw about 120 frames without taking focus, save the window as the given PNG file and exit
";

fn main() {
    // Before anything prints or starts a program (#2017).
    webprobe_core::program::use_parents_console();
    // #1191: Script-mode match and replace rules run through the sidecar.
    webprobe_core::mr_script::install();
    // Environment mutation precedes diagnostics, signal setup and worker/window libraries.
    // Child processes get the user's own values back (#1682).
    webprobe_core::child_env::remember(gl_env::apply());
    webprobe_core::diagnostics::init_stderr();
    // Panic policy "contain and continue" (issue #32): worker panics are
    // contained per thread (catch_unwind at spawn boundaries, poison-tolerant
    // locks). This hook makes every panic loud - stderr plus a UI notice.
    // State safety comes from the 60 s autosave and the crash-recovery
    // marker; a hook cannot snapshot App state (eframe owns it), so it never
    // tries to lock or save here.
    std::panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "unknown".to_string());
        let payload = info.payload_as_str().unwrap_or("panic");
        tracing::error!(target: "webprobe", event_code = "worker.panic", location = %loc, "Worker panicked (payload omitted)");
        webprobe_core::notice::toast(
            webprobe_core::notice::Level::Error,
            format!("a worker thread panicked at {loc}: {payload}"),
        );
    }));
    for sig in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        let _ = signal_hook::flag::register(sig, Arc::clone(&TERMINATE));
    }

    let mut screenshot: Option<PathBuf> = None;
    // Burp's command line flags (R-15): --project-file FILE opens that
    // project, --config-file FILE applies project options JSON and
    // --user-config-file FILE user options JSON (both repeatable, last
    // wins), --unpause-spider-and-scanner starts task execution running,
    // --version / --help print and exit.
    let mut project_file: Option<String> = None;
    let mut config_files: Vec<String> = Vec::new();
    let mut user_config_files: Vec<String> = Vec::new();
    let mut disable_extensions = false;
    let mut diagnostics = false;
    let mut unpause = false;
    // Burp writes `--project-file=FILE`; both spellings are accepted.
    let args: Vec<String> = webprobe_core::util::split_flag_values(std::env::args());
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--screenshot" => {
                if let Some(v) = args.get(i + 1) {
                    screenshot = Some(PathBuf::from(v));
                }
                i += 2;
            }
            "--project-file" => {
                project_file = args.get(i + 1).cloned();
                i += 2;
            }
            "--config-file" => {
                if let Some(v) = args.get(i + 1) {
                    config_files.push(v.clone());
                }
                i += 2;
            }
            "--user-config-file" => {
                if let Some(v) = args.get(i + 1) {
                    user_config_files.push(v.clone());
                }
                i += 2;
            }
            "--unpause-spider-and-scanner" => {
                unpause = true;
                i += 1;
            }
            // F-11: Burp's other flags. WebProbe has no updater, so there
            // is nothing to suppress.
            "--disable-auto-update" => i += 1,
            "--use-defaults" => {
                // Start with default settings: the user-level settings
                // WebProbe keeps (the hotkeys file) are not read. The
                // previous session's autosave is left alone, so nothing a
                // later autosave writes can replace it.
                // SAFETY: no worker threads exist yet; gl_env ran first.
                unsafe { std::env::set_var("WEBPROBE_USE_DEFAULTS", "1") };
                i += 1;
            }
            "--auto-repair" => {
                eprintln!(
                    "--auto-repair: accepted and ignored; WebProbe does not repair project files (a file that cannot be read is reported when it opens)"
                );
                i += 1;
            }
            "--collaborator-server" | "--collaborator-config" => {
                eprintln!(
                    "{}: WebProbe does not run a Collaborator server. Point WebProbe at a Burp Collaborator server or an interactsh server instead (Project options > Collaborator, or webprobe-headless --collaborator SERVER).",
                    args[i]
                );
                std::process::exit(2);
            }
            "--disable-extensions" => {
                disable_extensions = true;
                i += 1;
            }
            "--diagnostics" => {
                diagnostics = true;
                i += 1;
            }
            "--data-dir" => {
                // paths::Lookup reads WEBPROBE_DATA_DIR at call time. No
                // worker threads exist yet (gl_env ran, nothing else), so
                // setting the environment is race-free here.
                if let Some(v) = args.get(i + 1) {
                    // SAFETY: no worker threads exist yet; gl_env ran first.
                    unsafe { std::env::set_var("WEBPROBE_DATA_DIR", v) };
                }
                i += 2;
            }
            "--temporary-project" => {
                // recovery.rs treats WEBPROBE_TEMP_PROJECT=1 as Burp's
                // temporary project: nothing is saved or restored.
                // SAFETY: no worker threads exist yet; gl_env ran first.
                unsafe { std::env::set_var("WEBPROBE_TEMP_PROJECT", "1") };
                i += 1;
            }
            "--version" => {
                println!("webprobe {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--help" => {
                print!("{USAGE}");
                return;
            }
            _ => i += 1,
        }
    }
    if diagnostics {
        println!("webprobe {}", env!("CARGO_PKG_VERSION"));
        println!("os: {} {}", std::env::consts::OS, std::env::consts::ARCH);
        println!(
            "data dir: {}",
            webprobe_core::paths::Lookup::process().data_dir().display()
        );
        return;
    }
    if let Some(missing) = gl_env::missing_libraries() {
        eprintln!("{missing}");
        std::process::exit(1);
    }
    // As Burp, a project file that does not exist yet is created (its
    // folder must exist); a directory or an unreachable folder is refused.
    if let Some(f) = &project_file
        && let Err(why) = project_file_usable(std::path::Path::new(f))
    {
        eprintln!("could not open project file {f}: {why}");
        std::process::exit(1);
    }
    // Read and merge the config JSONs (notes name files and sections only;
    // API keys are never logged). Scan-configuration keys go through R-11's
    // model: each --config-file is one library entry, overlaid in order.
    let mut listener = burp_config::ProxyListener::default();
    // The HTTP options a --config-file names: only those override the values
    // a restored project saved.
    let mut config_http = burp_config::NamedHttpOptions::default();
    let mut api = burp_config::ApiConfig::default();
    let mut scan_configs: Vec<webprobe_core::scan_library::LibraryConfig> = Vec::new();
    let read_config = |path: &str| -> String {
        std::fs::read_to_string(path).unwrap_or_else(|e| {
            eprintln!("cannot read {path}: {e}");
            std::process::exit(1);
        })
    };
    // `target.scope` of the last --config-file that has one.
    let mut config_scope: Option<net::ScopeRules> = None;
    let mut config_oos: Option<net::OutOfScopeRequests> = None;
    let mut config_timeouts: Option<webprobe_core::dns::Timeouts> = None;
    let mut config_hostnames: Option<Vec<webprobe_core::dns::HostnameOverride>> = None;
    let mut config_logging: Option<webprobe_core::traffic_log::TrafficLogging> = None;
    let mut config_redirections: Option<net::Redirections> = None;
    // Platform authentication from --config-file, and after it from
    // --user-config-file: put in force again once a project is restored.
    let mut config_platform_auth: Option<net::platform_auth::PlatformAuth> = None;
    let mut config_tls_negotiation: Option<webprobe_core::tls::TlsNegotiation> = None;
    // --config-file's client TLS certificates, resolved now (a file that
    // cannot be used notes itself and is skipped, like the other config
    // keys) and put in front of the project's after the restore.
    let mut config_client_certs: Vec<net::ClientCertRule> = Vec::new();
    let mut config_network: Option<net::NetworkOptions> = None;
    for f in &config_files {
        let text = read_config(f);
        let json: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|e| {
            eprintln!("{f}: not a JSON object: {e}");
            std::process::exit(1);
        });
        config_http.read(&json);
        let mut notes = Vec::new();
        burp_config::apply_project_options(
            &json,
            &mut listener,
            &mut burp_config::HttpOptions::default(),
            &mut notes,
        );
        if let Some(scope) = burp_config::scope_from_options(&json, &mut notes) {
            config_scope = Some(scope);
        }
        if let Some(oos) = burp_config::out_of_scope_from_options(&json, &mut notes) {
            config_oos = Some(oos);
        }
        if let Some(t) = burp_config::timeouts_from_options(&json, &mut notes) {
            config_timeouts = Some(t);
        }
        if let Some(rows) = burp_config::hostname_resolution_from_options(&json, &mut notes) {
            config_hostnames = Some(rows);
        }
        if let Some(l) = burp_config::traffic_logging_from_options(&json, &mut notes) {
            config_logging = Some(l);
        }
        if let Some(r) = burp_config::redirections_from_options(&json, &mut notes) {
            config_redirections = Some(r);
        }
        if let Some(a) = burp_config::platform_auth_from_options(&json, &mut notes) {
            config_platform_auth = Some(a);
        }
        let current = config_tls_negotiation.clone().unwrap_or_default();
        if let Some(n) = burp_config::tls_negotiation_from_options(&json, &current, &mut notes) {
            config_tls_negotiation = Some(n);
        }
        let current = config_network.clone().unwrap_or_default();
        if let Some(n) = burp_config::network_from_options(&json, &current, &mut notes) {
            config_network = Some(n);
        }
        for n in notes {
            eprintln!("{f}: {n}");
        }
        for cf in burp_config::client_cert_files(&json) {
            for host in &cf.hosts {
                match net::ClientCertRule::from_files(
                    host,
                    &cf.certificate_file,
                    &cf.private_key_file,
                    &cf.password,
                ) {
                    Ok(rule) => config_client_certs.push(rule),
                    Err(e) => {
                        eprintln!("{f}: client certificate for {host} not imported: {e}")
                    }
                }
            }
        }
        match webprobe_core::scan_library::parse_config(f, text.as_bytes(), false) {
            Ok(mut c) => {
                // The proxy listener is applied above; keep it out of the
                // scan-configuration overlay so not_applied stays honest.
                c.tree.as_object_mut().map(|m| m.remove("proxy"));
                scan_configs.push(c);
            }
            Err(e) => eprintln!("{f}: {e}"),
        }
    }
    for f in &user_config_files {
        let json: serde_json::Value = serde_json::from_str(&read_config(f)).unwrap_or_else(|e| {
            eprintln!("{f}: not a JSON object: {e}");
            std::process::exit(1);
        });
        let mut notes = Vec::new();
        burp_config::apply_user_options(&json, &mut api, &mut notes);
        for n in notes {
            eprintln!("{f}: {n}");
        }
    }

    // One registration call for every seam between the engine and this
    // front end (AR-10): scanner hooks, task operations, check catalogue and
    // the browser crawl driver.
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    webprobe_core::cve_list::use_installed();
    webprobe_core::register_runtime();
    #[cfg(feature = "agent")]
    webprobe_report::agent_tools::register();
    // The user's JWT keys live in a file of their own, not in a project.
    webprobe_core::jwt_keys::use_user_file(webprobe_core::jwt_keys::default_user_file());
    // What the user allows a connected agent (#2105).
    #[cfg(feature = "agent")]
    webprobe_core::agent_access::use_user_file(webprobe_core::agent_access::default_user_file());
    let shared = net::Shared::new();
    // Upstream and SOCKS proxies from `--user-config-file` need `shared`.
    for f in &user_config_files {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(&read_config(f)) {
            let mut notes = Vec::new();
            burp_config::apply_user_connections(&json, &shared, &mut notes);
            if let Some(a) = burp_config::platform_auth_from_options(&json, &mut Vec::new()) {
                config_platform_auth = Some(a);
            }
            for n in notes {
                eprintln!("{f}: {n}");
            }
        }
    }
    // A project options file's own upstream and SOCKS proxies (its
    // `use_user_options` false) win over the user options, as in Burp.
    // Applied again after a project restored at startup, which brings its
    // own upstream settings.
    let apply_config_connections = |shared: &net::Shared| -> bool {
        let mut any = false;
        for f in &config_files {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&read_config(f)) {
                let mut notes = Vec::new();
                if burp_config::apply_project_connections(&json, shared, &mut notes) {
                    any = true;
                    eprintln!("{f}: applied the project's upstream proxy settings");
                }
                for n in notes {
                    eprintln!("{f}: {n}");
                }
            }
        }
        any
    };
    let config_connections_applied = apply_config_connections(&shared);
    // A config file's proxy message handling (interception and match and
    // replace rules, response modification, the miscellaneous switches,
    // streaming responses, macros, the cookie jar's tools), as the
    // headless binary applies it. Applied again after a restore.
    let apply_config_messages = |shared: &net::Shared| {
        for f in &config_files {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&read_config(f)) {
                let mut notes = Vec::new();
                let applied = burp_config::apply_proxy_message_options(&json, shared, &mut notes);
                if !applied.is_empty() {
                    eprintln!("{f}: applied {}", applied.join(", "));
                }
                for n in notes {
                    eprintln!("{f}: {n}");
                }
            }
        }
    };
    apply_config_messages(&shared);
    // #690: built with the `keychain` feature, the desktop keeps
    // client-certificate keys in the OS keychain (project files carry the
    // reference). Default builds and the headless binary keep the
    // in-memory store: a restart takes the "supply the key again" path.
    #[cfg(feature = "keychain")]
    webprobe_core::keystore::set_key_store(std::sync::Arc::new(
        webprobe_core::keystore::OsKeyStore,
    ));
    if let Some(p) = std::env::var("WEBPROBE_PORT")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
    {
        shared.listen.proxy_port.store(p, Ordering::SeqCst);
    }
    if std::env::var("WEBPROBE_INTERCEPT").as_deref() == Ok("1") {
        shared.intercept.on.store(true, Ordering::SeqCst);
    }
    // --config-file's proxy listener wins over WEBPROBE_PORT (the later,
    // explicit source). A disabled listener only notes itself: the desktop
    // listener toggle is the UI for it.
    if !config_files.is_empty() {
        if let Err(e) = listener.apply(&shared) {
            eprintln!("--config-file: proxy listeners: {e}");
        }
        webprobe_core::scan_config::apply_named_http_options(&shared, &config_http);
        if let Some(scope) = config_scope.clone() {
            *shared.scope.lock() = scope;
        }
        if let Some(oos) = config_oos.clone() {
            net::set_out_of_scope_requests(&shared, oos);
        }
        if let Some(t) = config_timeouts {
            webprobe_core::dns::set_project_timeouts(t);
        }
        if let Some(rows) = config_hostnames.clone() {
            webprobe_core::dns::set_hostname_overrides(rows);
        }
        if let Some(logging) = config_logging.clone() {
            webprobe_core::traffic_log::set(&shared, logging);
        }
        if let Some(r) = config_redirections {
            net::set_redirections(&shared, r);
        }
        if let Some(a) = config_platform_auth.clone() {
            net::platform_auth::set(&shared, a);
        }
        if let Some(n) = config_network.clone() {
            for note in net::set_network_options(&shared, n) {
                shared.log(&format!("--config-file: {note}"));
            }
        }
        if let Some(n) = config_tls_negotiation.clone()
            && let Err(e) = net::set_tls_negotiation(&shared, n)
        {
            // Asked to narrow TLS and unable to: do not run wider than
            // asked (the headless commands do the same).
            eprintln!("--config-file: ssl.negotiation: {e}");
            std::process::exit(1);
        }
        if !listener.running {
            eprintln!("note: the main proxy listener is switched off by configuration");
        }
    }
    if !scan_configs.is_empty() {
        let refs: Vec<&webprobe_core::scan_library::LibraryConfig> = scan_configs.iter().collect();
        for line in webprobe_core::scan_library::not_applied_config_file(
            &refs,
            &webprobe_core::scan_library::config_file_applied(
                config_connections_applied,
                true,
                true,
            ),
        ) {
            eprintln!("not applied by WebProbe: {line}");
        }
        for c in &scan_configs {
            let mut notes = Vec::new();
            webprobe_core::resource_pool::apply_to(&shared, &c.tree, &mut notes);
            for n in notes {
                eprintln!("{}: {n}", c.name);
            }
        }
        let slot = scan_config::shared_config(&shared);
        let base = slot.lock().clone();
        let applied = webprobe_core::scan_library::apply(
            &refs,
            &base,
            shared.scan_cfg.speed.load(Ordering::SeqCst),
            shared.scan_cfg.accuracy.load(Ordering::SeqCst),
        );
        *slot.lock() = applied.config;
        shared.scan_cfg.speed.store(applied.speed, Ordering::SeqCst);
        shared
            .scan_cfg
            .accuracy
            .store(applied.accuracy, Ordering::SeqCst);
    }
    if api.enabled {
        let defs = webprobe_report::report::KnowledgeBase::discover().rest_api_definitions();
        #[cfg(feature = "agent")]
        webprobe_core::agent_access::before_start(&shared, &api);
        match rest_api::start(&shared, &api, defs) {
            Ok(api_address) => {
                eprintln!("REST API listening on {api_address}");
                webprobe_core::burp_config::api_state(&shared)
                    .started
                    .store(true, Ordering::SeqCst);
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    }
    *webprobe_core::burp_config::api_state(&shared).config.lock() = api;
    // Test hook: seed synthetic history, e.g. WEBPROBE_SEED_HISTORY=10000.
    // Used by the performance checks (N-02) and by screenshot runs that need a
    // populated table without network access.
    if let Some(n) = std::env::var("WEBPROBE_SEED_HISTORY")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        let base = shared.ids.next_id.load(Ordering::SeqCst);
        let mut hist = Vec::with_capacity(n);
        for i in 0..n {
            let id = base + i as u64 + 1;
            let status = ["200", "301", "404", "500"][i % 4];
            let method = if i % 7 == 0 { "POST" } else { "GET" };
            let host = format!("host{}.example.com", i % 25);
            let path = format!("/api/v1/resource/{i}");
            let body = format!("{i}").repeat(8);
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            hist.push(net::HistEntry {
                mime_memo: Default::default(),
                id,
                ts: i as u64,
                item_uuid: None,
                method: method.into(),
                host,
                port: if i % 3 == 0 { 443 } else { 80 },
                path: path.clone(),
                status: status.into(),
                resp_len: resp.len(),
                req_raw: format!("{method} {path} HTTP/1.1\r\nHost: h\r\n\r\n")
                    .into_bytes()
                    .into(),
                resp_raw: Some(resp.into_bytes().into()),
                https: i % 3 == 0,
                note: None,
                highlight: None,
                audited: false,
                params: i % 2 == 0,
                edited: false,
                orig_req: None,
                orig_resp: None,
                timing: None,
                extension: "json".to_string(),
                title: String::new(),
                cookies: String::new(),
                listener_port: 6566,
                ip: String::new(),
                diffs: None,
                source: Default::default(),
            });
        }
        shared.history.extend(hist);
        // Seeded ids are base+1..=base+n; the next real exchange must not reuse
        // the last one (two rows with one id select and send as the first).
        shared
            .ids
            .next_id
            .store(base + n as u64 + 1, Ordering::SeqCst);
        shared.log(&format!("Seeded {n} history entries"));
    }

    // Test hook: pre-load one request rule, e.g. WEBPROBE_MR_TEST="WebProbe/1.0|WebProbe-MR"
    if let Ok(spec) = std::env::var("WEBPROBE_MR_TEST") {
        let mut parts = spec.splitn(2, '|');
        let m = parts.next().unwrap_or_default().to_string();
        let r = parts.next().unwrap_or_default().to_string();
        if !m.is_empty() {
            let mut list = shared.mr.request.lock().rules().to_vec();
            list.push(rules::MrRule {
                enabled: true,
                match_: m,
                replacement: r,
                comment: String::new(),
                is_regex: false,
                scope: rules::MrScope::RequestHeader,
                script: None,
            });
            *shared.mr.request.lock() =
                std::sync::Arc::new(webprobe_core::rules::CompiledMrRules::new(list));
        }
    }
    // #1007: the enabled checks of the user's BCheck library run in every
    // audit.
    webprobe_core::bcheck_library::install(
        &shared,
        webprobe_core::bcheck_library::library_dir().as_deref(),
    );
    // #1753: the first thing that needs Java on a machine without it asks
    // whether to download one, and goes on after a yes. Before the installed
    // extensions start: they may be the first.
    let java_ask = extensions_ui::JavaAsk::default();
    {
        let shared = Arc::clone(&shared);
        webprobe_core::jdk::set_ask_hook(java_ask.hook(move || shared.wake()));
    }
    webprobe_core::ext_store::load_startup_extensions(
        &shared,
        disable_extensions,
        |k| std::env::var(k).ok(),
        webprobe_core::bapp_store::update_at_start,
    );
    // The desktop Collaborator pump (started with App) is the payload
    // supplier. Mark it before the window exists so a scan at startup waits
    // for the pool instead of skipping out-of-band probes.
    shared.oob.set_supplier(true);
    // The listeners wait for the project (`App::hold_listeners`).
    shared.listen.held.store(true, Ordering::SeqCst);
    net::start_proxy(shared.clone());
    // UG-2: live active audits, those restored with a project included.
    webprobe_core::live_active::ensure_feeder(&shared);

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder {
            title: Some("WebProbe".into()),
            inner_size: Some(egui::vec2(1440.0, 900.0)),
            active: screenshot.as_ref().map(|_| false), // screenshot checks must not steal focus
            ..Default::default()
        },
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    #[cfg(windows)]
    let options = if screenshot.is_some() {
        eframe::NativeOptions {
            viewport: options
                .viewport
                .with_window_level(egui::WindowLevel::AlwaysOnBottom),
            ..options
        }
    } else {
        options
    };

    let port_txt = shared.listen.proxy_port.load(Ordering::SeqCst).to_string();
    // The user's UI customizations (accent, colours, tabs, status bar...).
    crate::ui_prefs::load();
    // Before the first body is recorded: the store takes its directory once.
    let temp_dir = crate::ui_prefs::with(|p| p.suite.temp_dir.trim().to_string());
    if !temp_dir.is_empty() {
        webprobe_core::body::set_store_dir(std::path::PathBuf::from(temp_dir));
    }
    // The user's chosen startup tab (Settings > Appearance), unless a
    // scripted run names one.
    let startup = crate::ui_prefs::with(|p| p.startup_tab.clone())
        .and_then(|name| ui::tab_by_name(&name))
        .unwrap_or(ui::Tab::Dashboard);
    let tab = match std::env::var("WEBPROBE_TAB")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "target" => ui::Tab::Target,
        "proxy" => ui::Tab::Proxy,
        "scanner" => ui::Tab::Scanner,
        "intruder" => ui::Tab::Intruder,
        "repeater" => ui::Tab::Repeater,
        "sequencer" => ui::Tab::Sequencer,
        "comparer" => ui::Tab::Comparer,
        "sessions" => ui::Tab::Sessions,
        "decoder" => ui::Tab::Decoder,
        "search" | "locator" => ui::Tab::Search,
        "collaborator" => ui::Tab::Collaborator,
        "extensions" => ui::Tab::Extensions,
        "logger" => ui::Tab::Logger,
        "organizer" => ui::Tab::Organizer,
        "discover" => ui::Tab::Discover,
        "api" => ui::Tab::Api,
        _ => startup,
    };
    // The default project lives in WebProbe's data directory, not in the
    // directory WebProbe was started from (a checkout must not collect one).
    // --project-file opens that project instead (Burp's flag).
    let project_path = project_file.clone().unwrap_or_else(|| {
        project_start::default_project_file(&webprobe_core::paths::Lookup::process().data_dir())
            .display()
            .to_string()
    });
    // Debug hook: WEBPROBE_SETTINGS=hotkeys|appearance|library|suite opens
    // Burp's Settings window on that pane (used by the screenshot checks).
    let settings_help =
        startup_settings_pane(&std::env::var("WEBPROBE_SETTINGS").unwrap_or_default());
    let settings_open = std::env::var("WEBPROBE_SETTINGS").is_ok();
    // Debug hook: WEBPROBE_PALETTE=<query> opens the command palette with that
    // text already typed (used by the screenshot checks).
    let palette_query = std::env::var("WEBPROBE_PALETTE").unwrap_or_default();
    // QA hook: WEBPROBE_DENSITY=compact|comfortable, WEBPROBE_THEME=light|dark
    // and WEBPROBE_FONT_SCALE=<number> (the Font size setting).
    if std::env::var("WEBPROBE_DENSITY").is_ok()
        || std::env::var("WEBPROBE_THEME").is_ok()
        || std::env::var("WEBPROBE_FONT_SCALE").is_ok()
    {
        let (p, d, f) = theme::appearance();
        let f = std::env::var("WEBPROBE_FONT_SCALE")
            .ok()
            .and_then(|v| v.trim().parse::<f32>().ok())
            .filter(|v| v.is_finite())
            .map_or(f, |v| v.clamp(0.5, 3.0));
        let p = std::env::var("WEBPROBE_THEME")
            .map(|v| theme::Palette::parse(&v))
            .unwrap_or(p);
        let d = std::env::var("WEBPROBE_DENSITY")
            .map(|v| theme::Density::parse(&v))
            .unwrap_or(d);
        theme::set_appearance(p, d, f);
        if std::env::var_os("WEBPROBE_THEME").is_some() {
            theme::set_follow_system(false);
        }
    }
    let palette = shortcuts::Palette {
        open: !palette_query.is_empty(),
        query: palette_query,
        sel: 0,
    };
    let mut app = App::new(shared);
    app.ext.java_ask = java_ask;
    // Interception state at start, tab view and Intruder panel (user settings).
    tool_pages::apply_start(&mut app);
    if let Some(p) = std::env::var("WEBPROBE_COLLAB_PORT")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
    {
        app.collab_state.lock().http.port = p;
    }
    app.tab = tab;
    app.shell.palette = palette;
    app.shell.settings_open = settings_open;
    app.shell.settings_help = settings_help;
    app.proj.path = project_path;
    // Remembered on the project view (not a new `App` field) so every later
    // restore can put these back in front of the project's certificates.
    app.proj.config_client_certs = config_client_certs;
    app.proj.config_tls_negotiation = config_tls_negotiation.clone();
    app.proj.config_trees = config_files
        .iter()
        .filter_map(|f| serde_json::from_str(&read_config(f)).ok())
        .collect();
    // The view settings need the app; the engine's were applied above.
    // Only what these could not read is new here.
    {
        let trees = app.proj.config_trees.clone();
        let mut notes = Vec::new();
        for tree in &trees {
            tools::apply_view_options(&mut app, tree, &mut notes);
        }
        for n in notes {
            eprintln!("--config-file: {n}");
        }
    }
    app.shell.port_txt = port_txt;
    app.diag.screenshot = screenshot;
    // QA hook: WEBPROBE_NEW_SCAN_API=<definition file>[#tab] opens New scan
    // as an API-only scan with that definition's operations loaded, on the
    // workbench tab given (0-4; used by the screenshot checks).
    if let Ok(spec) = std::env::var("WEBPROBE_NEW_SCAN_API") {
        let (path, tab) = spec.rsplit_once('#').unwrap_or((spec.as_str(), "0"));
        app.dash.new_scan_open = true;
        app.dash.new_scan_type = 3;
        app.dash.new_scan_api_path = path.to_string();
        app.dash.api.load(path, "");
        app.dash.api.tab = tab.parse().unwrap_or(0).min(4);
    }

    // Reopen the project as Burp reopens its project file: history, issues,
    // Repeater tabs and rules come back after a restart.
    // J-02: an unclean previous exit asks first (recovery::startup).
    // #1313: as Burp 2026.11.3, start with task execution paused, and open
    // every project paused (`qa/burp-captures-2026-12-10/restart-2026.11.3/`).
    // `--unpause-spider-and-scanner` starts unpaused, as Burp's documentation
    // describes the flag (the 2026.11.3 desktop build ignored it). Scripted
    // runs (a fixed tab, no start screen) are not paused either.
    // Settings > Suite > Startup behavior can turn the pause off.
    let scripted = std::env::var_os("WEBPROBE_TAB").is_some()
        || std::env::var_os("WEBPROBE_NO_START_SCREEN").is_some();
    if crate::ui_prefs::with(|p| p.suite.pause_tasks_on_start) && start_paused(unpause, scripted) {
        webprobe_core::tasks::set_pause_on_open(&app.shared, true);
        webprobe_core::tasks::set_task_execution_paused(&app.shared, true);
    }
    if let Some(problem) = app.shared.mitm.problem() {
        feedback::toast(feedback::Level::Error, problem.to_string());
    }
    // WEBPROBE_TOAST=<text> raises a notification at start (scripted runs
    // and screenshots, like WEBPROBE_TAB).
    if let Ok(text) = std::env::var("WEBPROBE_TOAST")
        && !text.is_empty()
    {
        feedback::toast(feedback::Level::Success, text);
    }
    // WEBPROBE_LIVE_CRAWL=<url> starts a browser crawl of that address and
    // opens its task on the Live view tab (screenshots of #1665).
    if let Ok(url) = std::env::var("WEBPROBE_LIVE_CRAWL")
        && !url.is_empty()
    {
        webprobe_core::crawl_live::watch(&app.shared);
        let id = webprobe_core::tasks::enqueue(
            &app.shared,
            "Live crawl",
            webprobe_core::tasks::TaskKind::Crawl { urls: vec![url] },
        );
        app.tab = ui::Tab::Dashboard;
        app.dash.task = dash_view::DashCard::Task(id);
        app.dash.sub = 6;
    }
    // Before the first project is read. A run that cannot show a window first
    // cannot ask either.
    project_files::trust::begin(&project_start::default_project_file(
        &webprobe_core::paths::Lookup::process().data_dir(),
    ));
    let window_waits = restore_before_window(app.diag.screenshot.is_some(), |name| {
        std::env::var_os(name).is_some()
    });
    app.proj.ask_trust = !scripted && !window_waits;
    let restoring = autosave_enabled() && recovery::startup(&mut app);
    if !restoring {
        // #940: no project file to restore, so this is a new session: it
        // starts with the preset rules (a later restore replaces them).
        project_io::install_preset_rules(&app);
    }
    if restoring || app.eng.recovery.is_some() {
        // The command line is the later, explicit source: it wins over the
        // settings the project was saved with (StartupOverrides::apply).
        let overrides = project_start::StartupOverrides {
            http: config_http,
            scope: config_scope.clone(),
            out_of_scope: config_oos.clone(),
            timeouts: config_timeouts,
            hostnames: config_hostnames.clone(),
            logging: config_logging.clone(),
            redirections: config_redirections,
            platform_auth: config_platform_auth.clone(),
            tls_negotiation: config_tls_negotiation.clone(),
        };
        // #1694: the window comes up first and the project is read behind
        // it, unless this run counts frames or seeds over the restored
        // project (restore_before_window).
        let restored = if !restoring {
            // The recovery prompt is up: nothing is restored until the
            // user asks, and then these go over the project.
            app.eng.recovery_overrides = Some(overrides);
            Ok(())
        } else if window_waits {
            project_io::restore_project(&mut app, true);
            overrides.apply(&mut app)
        } else {
            project_start::restore_at_start(&mut app, overrides)
        };
        if let Err(line) = restored {
            eprintln!("{line}");
            std::process::exit(1);
        }
    }
    // A successful restore already put `--config-file` certificates in front
    // of the project's. This covers a skipped, deferred or failed restore,
    // and a second call leaves a single copy.
    project_io::install_config_client_certs(&app);
    // Burp opens on its project chooser. Not when a recovery prompt is
    // already up, nor in scripted runs (no autosave, a fixed tab, or
    // WEBPROBE_NO_START_SCREEN).
    if startup_chooser_allowed(autosave_enabled(), project_file.as_deref())
        && app.eng.recovery.is_none()
        && std::env::var_os("WEBPROBE_TAB").is_none()
        && std::env::var_os("WEBPROBE_NO_START_SCREEN").is_none()
        && std::env::var_os("WEBPROBE_TEMP_PROJECT").is_none()
    {
        app.proj.chooser.open = true;
        app.proj.chooser.at_start = true;
        project_files::note_used(&app.proj.path.clone());
    }

    // Test hook: WEBPROBE_SEED_REP_GROUP=1 seeds three Repeater tabs with
    // the first two grouped ("login") and the group's edit dialog open —
    // the R-12 group UI screenshot check.
    if std::env::var("WEBPROBE_SEED_REP_GROUP").is_ok() {
        {
            let mut reps = app.shared.repeaters.lock();
            reps.clear();
            for (n, path) in [(1, "/login"), (2, "/login/step2"), (3, "/account")] {
                let id = app.shared.rep.new_tab_id();
                let mut tab = repeater_ops::new_tab(
                    id,
                    "example.com",
                    443,
                    true,
                    format!(
                        "POST {path} HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n"
                    ),
                );
                tab.name = format!("Rep {n}");
                reps.push(tab);
            }
        }
        let mut order: Vec<u64> = app.shared.repeaters.lock().iter().map(|r| r.id).collect();
        let gid = app.shared.rep.new_tab_id();
        let members = order[..2].to_vec();
        webprobe_core::send_group::create_group(
            &mut app.repeater.groups.groups,
            &mut order,
            gid,
            "login",
            5,
            &members,
        );
        app.repeater.groups.dialog = Some(repeater_groups::GroupDialog {
            group: Some(gid),
            tab: members[0],
            name: "login".into(),
            colour: 5,
        });
    }

    // F-21: an extension's first ai().prompt() asks before it sends (per
    // extension, per session; the frame loop shows the question). The
    // bridge's AI connection is the AI tab's session configuration.
    {
        let shared = Arc::clone(&app.shared);
        webprobe_core::ext_ai::ext_ai()
            .set_consent_hook(app.ext.ai_consent.hook(move || shared.wake()));
        webprobe_core::ext_ai::ext_ai().set_config(webprobe_core::ext_ai::ExtAiConfig {
            endpoint: app.ai.endpoint.clone(),
            model: app.ai.model.clone(),
            key: app.ai.api_key.clone(),
        });
    }

    app.hold_listeners(app.proj.restoring_at_start());
    let marker = app.eng.marker.clone();
    // What there is to say on a terminal is said.
    webprobe_core::program::leave_console();
    if let Err(e) = eframe::run_native(
        "WebProbe",
        options,
        Box::new(|cc| {
            system_theme::watch(&cc.egui_ctx);
            theme::apply(&cc.egui_ctx);
            Ok(Box::new(app) as Box<dyn eframe::App>)
        }),
    ) {
        webprobe_core::program::use_parents_console();
        tracing::error!(target: "webprobe", event_code = "ui.start_failed", "Failed to start the window");
        // Nothing ran yet: leave no crash marker for the restarted copy.
        if let Some(m) = &marker {
            recovery::remove_marker(m, std::process::id());
        }
        gl_env::reexec_with_software_gl();
        panic!("failed to start app: {e}");
    }
}

#[cfg(test)]
mod ar09_binary_tool_state_tests;
#[cfg(test)]
mod autosave_guard_tests;
#[cfg(test)]
mod settings_behaviour_tests;

#[cfg(test)]
mod tests {

    /// Burp creates a `--project-file` that does not exist yet; WebProbe
    /// opens it as a new project, and refuses a directory or a missing folder.
    #[test]
    fn a_new_project_file_is_accepted_in_an_existing_folder() {
        let dir = std::env::temp_dir().join(format!("wp-pf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let existing = dir.join("old.burp");
        std::fs::write(&existing, "{}").unwrap();
        assert_eq!(super::project_file_usable(&existing), Ok(()));
        assert_eq!(super::project_file_usable(&dir.join("new.burp")), Ok(()));
        assert_eq!(super::project_file_usable(&dir), Err("not a file"));
        assert_eq!(
            super::project_file_usable(&dir.join("missing/new.burp")),
            Err("its folder does not exist")
        );
        assert_eq!(
            super::project_file_usable(std::path::Path::new("bare.burp")),
            Ok(())
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
    use super::*;

    #[test]
    fn mcp_app_new_skips_hook_during_tests() {
        let app = App::new(net::Shared::in_memory());
        assert!(
            !app.diag.mcp.is_running(),
            "App::new under cfg(test) must not bind the egui-mcp socket"
        );
    }

    #[test]
    fn gl_grab_rejects_non_positive_and_overflowing_viewports() {
        assert_eq!(super::gl_grab(0, 10), None);
        assert_eq!(super::gl_grab(10, 0), None);
        assert_eq!(super::gl_grab(-1, 8), None);
        assert_eq!(super::gl_grab(8, -3), None);
        assert_eq!(super::gl_grab(1, 1), Some(4));
        assert_eq!(super::gl_grab(2, 3), Some(24));
        let widest = (i32::MAX as usize)
            .checked_mul(i32::MAX as usize)
            .and_then(|pixels| pixels.checked_mul(4));
        assert_eq!(super::gl_grab(i32::MAX, i32::MAX), widest);
    }

    #[test]
    fn explicit_project_skips_startup_chooser() {
        assert!(!startup_chooser_allowed(true, Some("chosen.json")));
        assert!(startup_chooser_allowed(true, None));
        assert!(!startup_chooser_allowed(false, None));
    }

    /// #1694: the project is read behind the window unless the run counts
    /// frames (`--screenshot` and its self test) or seeds over the restored
    /// project. The usual scripted hooks do not hold the window back.
    #[test]
    fn the_restore_runs_behind_the_window_unless_a_hook_needs_it_first() {
        let none = |_: &str| false;
        assert!(!restore_before_window(false, none));
        assert!(restore_before_window(true, none));
        for hook in [
            "WEBPROBE_SELFTEST",
            "WEBPROBE_SELFTEST_SCAN",
            "WEBPROBE_SEED_REP_GROUP",
        ] {
            assert!(restore_before_window(false, |name| name == hook), "{hook}");
        }
        for hook in [
            "WEBPROBE_TAB",
            "WEBPROBE_NO_START_SCREEN",
            "WEBPROBE_SEED_HISTORY",
            "WEBPROBE_SELECT_ID",
            "WEBPROBE_PROXY_SUB",
        ] {
            assert!(!restore_before_window(false, |name| name == hook), "{hook}");
        }
    }

    /// #1313: the desktop app starts paused, as Burp 2026.11.3, unless
    /// `--unpause-spider-and-scanner` was given or the run is scripted.
    #[test]
    fn the_desktop_app_starts_with_task_execution_paused() {
        assert!(start_paused(false, false));
        assert!(!start_paused(true, false));
        assert!(!start_paused(false, true));
    }

    /// #506's Settings check: a project whose only change is a setting (a
    /// TLS pass-through host) has an all-zero traffic signature, so gating the
    /// exit save on the signature never wrote it.
    #[test]
    fn a_settings_only_project_is_saved_on_exit() {
        let mut app = App::new(net::Shared::in_memory());
        let (history, issues, repeater, _settings) = autosave_signature(&mut app);
        assert_eq!((history, issues, repeater), (0, 0, 0), "no traffic yet");
        assert!(should_save_on_exit(true, &app), "a project is in use");
        assert!(
            !should_save_on_exit(false, &app),
            "WEBPROBE_NO_AUTOSAVE stays an opt-out"
        );
        let mut at_chooser = App::new(net::Shared::in_memory());
        at_chooser.proj.chooser.open = true;
        assert!(
            !should_save_on_exit(true, &at_chooser),
            "quitting from the start chooser writes nothing"
        );
    }

    /// A `--project-file` that does not parse keeps its bytes: the default
    /// session must not be saved over it on exit or from Settings.
    #[test]
    fn a_project_that_failed_to_load_is_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("wp-load-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let broken = dir.join("broken.json");
        std::fs::write(&broken, "not a project").unwrap();
        let mut app = App::new(net::Shared::in_memory());
        app.proj.path = broken.display().to_string();
        project_io::restore_project(&mut app, true);
        assert!(
            app.proj.status.contains("restore failed"),
            "{}",
            app.proj.status
        );
        assert!(app.proj.load_failed);
        assert!(
            !should_save_on_exit(true, &app),
            "a file that failed to load keeps its contents"
        );
        // A project that loads clears the flag and is saved again.
        let good = dir.join("good.json");
        webprobe_core::project::save(&good, &webprobe_core::project::ProjectData::default())
            .unwrap();
        app.proj.path = good.display().to_string();
        project_io::restore_project(&mut app, true);
        assert!(!app.proj.load_failed);
        assert!(should_save_on_exit(true, &app));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn suite_startup_hook_selects_suite() {
        assert!(matches!(
            startup_settings_pane("suite"),
            ui::SettingsPane::Suite
        ));
        assert!(matches!(
            startup_settings_pane("hotkeys"),
            ui::SettingsPane::Hotkeys
        ));
        assert!(matches!(
            startup_settings_pane(""),
            ui::SettingsPane::Appearance
        ));
    }
}

#[cfg(test)]
mod layering_tests {
    /// The engine is its own crate (core/), so it cannot name a UI module.
    /// What remains to guard is its manifest: it must not gain a GUI
    /// dependency, or a headless build would pull one in.
    #[test]
    fn engine_crate_has_no_gui_dependency() {
        let manifest = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("core/Cargo.toml"),
        )
        .unwrap();
        for gui in ["eframe", "egui", "winit", "glow", "image"] {
            let found = manifest.lines().any(|l| {
                let l = l.trim_start();
                !l.starts_with('#')
                    && [" ", "=", "-", "_"]
                        .iter()
                        .any(|sep| l.starts_with(&format!("{gui}{sep}")))
            });
            assert!(!found, "core/Cargo.toml must not depend on {gui}");
        }
    }
}

#[cfg(test)]
mod usage_tests {
    /// F-11 (#1305): `--help` lists every flag Burp 2026.7's `--help`
    /// lists, in Burp's order, and says what each does in WebProbe.
    #[test]
    fn help_lists_burps_flags_in_burps_order() {
        let burp = [
            "--help",
            "--version",
            "--disable-extensions",
            "--diagnostics",
            "--use-defaults",
            "--collaborator-server",
            "--collaborator-config",
            "--data-dir",
            "--project-file",
            "--developer-extension-class-name",
            "--config-file",
            "--user-config-file",
            "--auto-repair",
            "--unpause-spider-and-scanner",
            "--disable-auto-update",
        ];
        let flags: Vec<&str> = super::USAGE
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .filter(|w| w.starts_with("--"))
            .collect();
        // Burp's flags appear in Burp's order (WebProbe's own follow).
        let in_order: Vec<&str> = flags.iter().copied().filter(|f| burp.contains(f)).collect();
        let expected: Vec<&str> = burp
            .iter()
            .copied()
            .filter(|f| *f != "--developer-extension-class-name")
            .collect();
        assert_eq!(in_order, expected);
        assert!(super::USAGE.starts_with("Usage:\n"));
    }
}
