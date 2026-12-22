// WebProbe entry point.
// Normal start: opens the desktop app. `--screenshot <file.png>`: draws ~120
// frames without taking focus, saves the window picture as PNG and exits.

use webprobe_core::ai;
use webprobe_core::analysis;
use webprobe_core::burp_config;
use webprobe_core::codec;
mod analysis_ui;
mod diag_state;
mod file_chooser;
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
mod search_view;
use search_view::SearchView;
#[cfg(feature = "agent")]
mod agent_card;
mod api_workbench_ui;
mod crawl_live_ui;
mod dash_view;
mod event_log_view;
use dash_view::DashView;
mod help_guides;
mod hist_view;
mod macro_editor;
mod schedule;
use hist_view::HistView;
mod target_view;
use target_view::TargetView;
mod ext_view;
use ext_view::ExtView;
mod intruder_view;
use intruder_view::IntruderView;
mod org_view;
use org_view::OrgView;
mod log_view;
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
use webprobe_core::decoder_ops;
mod discovery;
mod engagement;
mod export_guard;
mod ext_menu;
mod feedback;
use webprobe_core::interactsh;
use webprobe_core::intercept_rules;
use webprobe_glenv as gl_env;
mod history_filter;
use webprobe_core::intruder;
mod issue_view;
use webprobe_core::intruder_run;
mod intruder_history;
mod intruder_ui;
use webprobe_core::logger;
mod manual_issue_ui;
mod mcp_hook;
mod msgpane;
mod nav;
mod reqfmt;
mod timefmt;
use webprobe_core::net;
use webprobe_core::notice;
mod browser_launch_task;
mod onboarding;
pub(crate) use webprobe_browser as browser_launch;
use webprobe_core::organizer;
use webprobe_core::project;
use webprobe_core::project_files;
use webprobe_core::rest_api;
mod extensions_ui;
mod project_io;
mod project_start;
mod proxy_settings;
mod recovery;
mod repaint;
mod repeater_groups;
mod repeater_ops;
mod report;
mod sequencer_ui;
mod sessions_ui;
use webprobe_core::rules;
mod rules_ui;
mod save_as;
mod save_dir;
use webprobe_core::scan;
use webprobe_core::scan_config;
use webprobe_core::seq_bits;
mod scan_config_ui;
mod scan_library_ui;
mod settings_dialog;
mod shortcuts;
mod site_index;
mod site_map;
mod sitemap_compare_ui;
use webprobe_core::sync;
use webprobe_core::tasks;
mod tab_order;
mod table;
mod team_ui;
mod theme;
use webprobe_core::tls;
mod tool_state;
mod tools;
mod ui;
mod ui_prefs;
mod ui_prefs_ui;
mod widgets;
use webprobe_core::upstream;
use webprobe_core::util;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::sync::Mutex;

use eframe::egui::{self, ViewportCommand};

/// The history and issue rows the site map tree is built from.
/// The third member says, per entry, whether it is a crawler item (its id comes
/// from the crawl counter, so selection keys on (is_crawl, id)).
pub type SiteCache = (Vec<net::HistEntry>, Vec<(String, String)>, Vec<bool>);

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
    /// The Search window: query, options and results.
    pub search: SearchView,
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

/// One proxy history row flattened for mirroring: `(id, ts, method, host,
/// port, path, status, req_len, resp_len, mime, item_uuid)`.
///
/// `ts` and `mime` are carried alongside the fields the Logger stores so the
/// mirroring step stays pure: it never touches `Shared` and can be tested
/// without a window or a `net::Shared`. `item_uuid` is the history item's
/// F-26 identity: the mirrored Logger row carries the same value, so one
/// exchange has one identity (design D1, #1317).
type HistRow = (
    u64,
    u64,
    String,
    String,
    u16,
    String,
    String,
    usize,
    usize,
    String,
    Option<String>,
);

/// Whether the Logger mirrors this history row: the proxy's rows only. A
/// tool's send has its own Logger row, from the tool exchange log.
fn mirrored_to_logger(e: &net::HistEntry) -> bool {
    e.source.is_proxy()
}

impl App {
    /// Mirror proxy history into the Logger, once per history id.
    ///
    /// Rows are copied out under the history lock, the lock is dropped, and
    /// only then is the Logger touched: nothing here may re-enter the history
    /// mutex (the proxy thread holds it while appending).
    fn sync_logger(&mut self) {
        // Logger's "Logging on" switch: while off, new traffic is not mirrored.
        if !self.log.on {
            let (len, last) = self.shared.history.stamp();
            if len > 0 {
                self.log.cursor = len;
                self.log.cursor_id = last;
                self.log.seen = self.shared.history.max_id();
            }
            return;
        }
        // Incremental: rows_since returns only rows added since the last
        // pass (resyncing when earlier rows changed), so a frame costs
        // O(new rows), not O(history). The old whole-history scan ran on
        // every frame under the history lock and stalled the proxy threads
        // waiting to record traffic.
        let (entries, cursor, cursor_id, _resynced) = self
            .shared
            .history
            .rows_since(self.log.cursor, self.log.cursor_id);
        self.log.cursor = cursor;
        self.log.cursor_id = cursor_id;
        // Loading a project replaces history with ids that can be lower
        // than what was already mirrored; resync rather than go dark.
        if self.shared.history.max_id() < self.log.seen {
            self.log.seen = 0;
        }
        let mut rows: Vec<HistRow> = Vec::new();
        let capture = self.log.logger.capture.clone();
        let filtering = capture.capture_enabled && !capture.is_default();
        let newest = entries.iter().map(|e| e.id).max().unwrap_or(0);
        for e in &entries {
            // #1666: a Scanner or crawl request listed in history reaches
            // the Logger as a tool exchange (below); mirroring its history
            // row too would list it twice.
            if !mirrored_to_logger(e) {
                continue;
            }
            // The capture filter: an exchange it turns away never becomes
            // a row (and is not looked at again: `seen` moves past it).
            if filtering && e.id > self.log.seen {
                let mime = response_mime(e);
                let captured = capture.accepts(&logger::CaptureRow {
                    tool: "Proxy",
                    status: &e.status,
                    mime: &mime,
                    in_scope: self
                        .shared
                        .scope
                        .lock()
                        .in_scope_exchange(e.https, &e.host, e.port, &e.path),
                    parameterized: e.params,
                    request: &e.req_raw,
                    response: e.resp_raw.as_deref().unwrap_or_default(),
                });
                if !captured {
                    continue;
                }
            }
            rows.push((
                e.id,
                e.ts,
                e.method.clone(),
                e.host.clone(),
                e.port,
                e.path.clone(),
                e.status.clone(),
                e.req_raw.len(),
                e.resp_raw.as_ref().map(|r| r.len()).unwrap_or(e.resp_len),
                response_mime(e),
                e.item_uuid.clone(),
            ));
        }
        mirror_history(&mut self.log.logger, &mut self.log.seen, &rows);
        self.log.seen = self.log.seen.max(newest);
        let mut sent = self.shared.ui_events.take_tool_exchanges();
        if filtering {
            let scope = self.shared.scope.lock().clone();
            sent.retain(|t| {
                capture.accepts(&logger::CaptureRow {
                    tool: t.tool,
                    status: &t.status,
                    mime: &t.mime,
                    in_scope: scope.in_scope_exchange(t.https, &t.host, t.port, &t.path),
                    parameterized: t.path.contains('?')
                        || webprobe_core::util::find_head_end(&t.request)
                            .is_some_and(|end| end < t.request.len()),
                    request: &t.request,
                    response: t.response.as_deref().unwrap_or_default(),
                })
            });
        }
        mirror_tool_log(&mut self.log.logger, sent);
    }
}

/// Append what the tools sent (Repeater, Intruder, Scanner, ...) to `logger`.
fn mirror_tool_log(logger: &mut logger::Logger, sent: Vec<net::ToolExchange>) {
    for t in sent {
        logger.push(logger::LogEntry {
            ts: t.ts,
            tool: t.tool.to_string(),
            method: t.method,
            host: t.host,
            port: t.port,
            https: t.https,
            path: t.path,
            status: t.status,
            req_len: t.req_len,
            resp_len: t.resp_len,
            mime: t.mime,
            source: t.tool.to_ascii_lowercase(),
            request: Some(t.request),
            response: t.response,
            timing: t.timing,
            task: t.task,
            ..Default::default()
        });
    }
}

/// Append `rows` to `logger` in order, skipping any id at or below `*seen`,
/// and advance `*seen` to the highest id mirrored. Pure: no locks, no I/O.
fn mirror_history(logger: &mut logger::Logger, seen: &mut u64, rows: &[HistRow]) {
    for (id, ts, method, host, port, path, status, req_len, resp_len, mime, item_uuid) in rows {
        if *id <= *seen {
            continue;
        }
        logger.push(logger::LogEntry {
            ts: *ts,
            tool: "Proxy".to_string(),
            method: method.clone(),
            host: host.clone(),
            port: *port,
            path: path.clone(),
            status: status.clone(),
            req_len: *req_len,
            resp_len: *resp_len,
            mime: mime.clone(),
            source: "proxy".to_string(),
            hist_id: Some(*id),
            // F-26 (#1317): one exchange, one identity - the mirrored row
            // carries the history item's uuid; `push` assigns a fresh one
            // only when this is `None` (tool rows).
            item_uuid: item_uuid.clone(),
            ..Default::default() // `push` assigns the logger id
        });
        *seen = (*seen).max(*id);
    }
}

/// `type/subtype` of the recorded response's Content-Type, else the entry's
/// URL extension, else empty. Reads only the response head.
fn response_mime(entry: &net::HistEntry) -> String {
    if let Some(resp) = &entry.resp_raw {
        let head_end = util::find_head_end(resp).unwrap_or(resp.len());
        let head = String::from_utf8_lossy(&resp[..head_end]);
        for line in head.split("\r\n").flat_map(|l| l.split('\n')) {
            if let Some((name, value)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("content-type")
            {
                let essence = value.split(';').next().unwrap_or("").trim().to_lowercase();
                if !essence.is_empty() {
                    return essence;
                }
            }
        }
    }
    entry.extension.clone()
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

fn autosave_signature(app: &App) -> (usize, usize, usize, u64) {
    (
        app.shared.history.len(),
        app.shared.issues.lock().len(),
        app.shared
            .repeaters
            .lock()
            .iter()
            .map(|r| r.history.len() + r.request.len())
            .sum(),
        settings_signature(app),
    )
}

/// The project settings that can change without any traffic: the target
/// scope, the streaming-response settings and the HTTP options. A change
/// to one of them (in Settings, or by an extension's project options
/// import, #704 item 7 and #705 item 5) is a change the minute autosave
/// must see, not only the save on exit.
fn settings_signature(app: &App) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    app.shared.scope.lock().cache_key().hash(&mut h);
    format!("{:?}", *app.shared.streaming().lock()).hash(&mut h);
    format!(
        "{:?}",
        webprobe_core::scan_config::http_options(&app.shared)
    )
    .hash(&mut h);
    // #941: WebSocket match and replace rules and their scope flag are
    // edited on Proxy > Match and replace, outside the Settings dialog, so
    // nothing else checkpoints them.
    format!("{:?}", app.shared.ws.rules.lock().rules()).hash(&mut h);
    // The HTTP rules and their scope flag sit on the same tab (#939).
    format!("{:?}", app.shared.mr.request.lock().rules()).hash(&mut h);
    format!("{:?}", app.shared.mr.response.lock().rules()).hash(&mut h);
    webprobe_core::net::mr_in_scope_only(&app.shared).hash(&mut h);
    {
        let oos = webprobe_core::net::out_of_scope_requests(&app.shared);
        (oos.drop_all, oos.scope.key(), oos.custom.cache_key()).hash(&mut h);
    }
    app.shared
        .ws
        .rules_in_scope_only
        .load(std::sync::atomic::Ordering::SeqCst)
        .hash(&mut h);
    h.finish()
}

impl eframe::App for App {
    fn raw_input_hook(&mut self, ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        self.diag.mcp.inject(ctx, raw_input);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Held messages (HTTP and WebSocket) go on as they are: no proxy
        // thread stays blocked waiting for a verdict.
        webprobe_core::net::intercept_release_all(&self.shared, false);
        crate::browser_launch_task::wait_for_pending_launch(&self.shared);
        browser_launch::close_launched_browsers(&self.shared);
        // A background save still writing finishes first: the process must
        // not end in the middle of it, nor race the save below (AR-06).
        webprobe_core::util::wait_for_workers(
            |name| name == "project-save",
            std::time::Duration::from_secs(10),
        );
        if should_save_on_exit(autosave_enabled(), self) {
            let _ = project_io::save_project(self, true);
        }
        // #881: extensions unload while the app is still up (after the save
        // above, which collects their data), so their unloading handlers
        // run, as when Burp exits.
        webprobe_core::ext_store::unload_all(&self.shared);
        recovery::shutdown(self);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = &ui.ctx().clone();
        self.diag.mcp.begin_frame();
        // SIGTERM / SIGINT: close through the normal path, so on_exit saves
        // the project and the next start shows no crash-recovery prompt.
        if TERMINATE.load(Ordering::SeqCst) {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        theme::apply_current(ctx);
        // #1694: the restore at start reads the project behind the window.
        // Until it is in, the window shows only that; the tools, the
        // autosave and everything else below wait for the project.
        if self.proj.restoring_at_start() && project_start::poll_opening(self) {
            project_start::restoring_view(self, ui);
            // A driver on the egui-mcp socket still gets its answers.
            self.diag.mcp.frame(ctx);
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
            return;
        }
        // Montoya project(): the extension bridge learns which file is open.
        webprobe_core::ext_calls::set_open_project(&self.shared, &self.proj.path);
        // #1702: saves and exports default to the project's folder.
        save_dir::set_project(&self.proj.path);
        // Autosave once a minute when the project changed.
        tick_minute_autosave(self);
        // A project being read for Open: switch over when it is ready, and
        // keep looking while it is not.
        if project_start::poll_opening(self) {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        }
        // Montoya project options: apply an extension's Repeater import,
        // then mirror Repeater's settings for the next export (#633).
        {
            let slot = webprobe_core::burp_config::repeater_state(&self.shared);
            if let Some(imported) = slot.imported.lock().take() {
                self.rops.apply_options(&imported);
            }
            let mirrored = self.rops.options_snapshot();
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
        if team_ui::poll(self) {
            ctx.request_repaint();
        }
        project_io::drain_save_results(self);
        tools::drain_tool_sends(self);
        intruder_ui::poll_preparing(self);
        for text in crate::ext_menu::drain_status() {
            feedback::toast(feedback::Level::Info, text);
        }
        feedback::drain(&mut self.shell.toasts);
        self.shell.toasts.tick(std::time::Instant::now());
        // Mirror new proxy traffic before drawing, so the Logger view and the
        // history table show the same frame's entries.
        self.sync_logger();
        // Collaborator refill and interaction matching run on the
        // collaborator-pump thread, not here. A minimized window does not
        // repaint, and a scan would otherwise skip its out-of-band probes.
        ui::show(self, ui);
        // #1253: the attack history's results windows and the close dialog,
        // over whichever tab is shown.
        intruder_history::show(self, ctx);
        // F-21: an unanswered AI consent question, over whichever tab is shown.
        extensions_ui::show_ai_consent(self, ctx);
        // #1702: the "Save as" chooser of Save item, and its write.
        save_as::show(ctx);
        self.shell.toasts.show(ctx);
        // A toast's Undo, whichever tab is shown.
        ui::poll_history_undo(self);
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
        let working = self.shared.scan.is_busy()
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
            log: LogView::default(),
            org: OrgView::default(),
            intr: IntruderView::default(),
            ext: ExtView::default(),
            target: TargetView::default(),
            hist: HistView::default(),
            dash: DashView::default(),
            search: SearchView::default(),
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
    // #1191: Script-mode match and replace rules run through the sidecar.
    webprobe_core::mr_script::install();
    // Environment mutation precedes diagnostics, signal setup and worker/window libraries.
    gl_env::apply();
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
    let mut http = burp_config::HttpOptions::default();
    let mut api = burp_config::ApiConfig::default();
    let mut scan_configs: Vec<webprobe_core::scan_library::LibraryConfig> = Vec::new();
    let read_config = |path: &str| -> String {
        std::fs::read_to_string(path).unwrap_or_else(|e| {
            eprintln!("cannot read {path}: {e}");
            std::process::exit(1);
        })
    };
    // Whether a --config-file named http.http2.enable_http2: only then does
    // it override the value a restored project saved.
    let mut http_explicit = false;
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
    for f in &config_files {
        let text = read_config(f);
        let json: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|e| {
            eprintln!("{f}: not a JSON object: {e}");
            std::process::exit(1);
        });
        http_explicit |= json.pointer("/http/http2/enable_http2").is_some();
        let mut notes = Vec::new();
        burp_config::apply_project_options(&json, &mut listener, &mut http, &mut notes);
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
        if let Some(n) = burp_config::tls_negotiation_from_options(&json, &mut notes) {
            config_tls_negotiation = Some(n);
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
    webprobe_core::register_runtime();
    #[cfg(feature = "agent")]
    webprobe_report::agent_tools::register();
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
        shared
            .listen
            .proxy_port
            .store(listener.port, Ordering::SeqCst);
        webprobe_core::scan_config::apply_http_options(&shared, &http);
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
        if let Some(n) = config_tls_negotiation.clone()
            && let Err(e) = net::set_tls_negotiation(&shared, n)
        {
            // Asked to narrow TLS and unable to: do not run wider than
            // asked (the headless commands do the same).
            eprintln!("--config-file: ssl.negotiation: {e}");
            std::process::exit(1);
        }
        if !listener.running {
            eprintln!("note: proxy listener disabled by configuration");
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
                diffs: 0,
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
    webprobe_core::ext_store::load_startup_extensions(&shared, disable_extensions, |k| {
        std::env::var(k).ok()
    });
    // The desktop Collaborator pump (started with App) is the payload
    // supplier. Mark it before the window exists so a scan at startup waits
    // for the pool instead of skipping out-of-band probes.
    shared.oob.set_supplier(true);
    net::start_proxy(shared.clone());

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
        "search" => ui::Tab::Search,
        "collaborator" => ui::Tab::Collaborator,
        "extensions" => ui::Tab::Extensions,
        "logger" => ui::Tab::Logger,
        "organizer" => ui::Tab::Organizer,
        "discover" => ui::Tab::Discover,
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
    }
    let palette = shortcuts::Palette {
        open: !palette_query.is_empty(),
        query: palette_query,
        sel: 0,
    };
    let mut app = App::new(shared);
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
    if start_paused(
        unpause,
        std::env::var_os("WEBPROBE_TAB").is_some()
            || std::env::var_os("WEBPROBE_NO_START_SCREEN").is_some(),
    ) {
        webprobe_core::tasks::set_pause_on_open(&app.shared, true);
        webprobe_core::tasks::set_task_execution_paused(&app.shared, true);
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
            http: http_explicit.then(|| http.clone()),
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
        } else if restore_before_window(app.diag.screenshot.is_some(), |name| {
            std::env::var_os(name).is_some()
        }) {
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

    let marker = app.eng.marker.clone();
    if let Err(e) = eframe::run_native(
        "WebProbe",
        options,
        Box::new(|cc| {
            theme::apply(&cc.egui_ctx);
            Ok(Box::new(app) as Box<dyn eframe::App>)
        }),
    ) {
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
        let app = App::new(net::Shared::in_memory());
        let (history, issues, repeater, _settings) = autosave_signature(&app);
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

    fn row(id: u64, path: &str) -> HistRow {
        (
            id,
            id * 10,
            "GET".to_string(),
            "example.com".to_string(),
            80,
            path.to_string(),
            "200".to_string(),
            42,
            128,
            "text/html".to_string(),
            None,
        )
    }

    /// F-26 (#1317, design D1): one exchange, one identity - a mirrored
    /// Logger row carries the history item's uuid, not a fresh one.
    #[test]
    fn mirrored_row_carries_the_history_items_identity() {
        let mut log = logger::Logger::new(10);
        let mut seen = 0;
        let mut r = row(1, "/a");
        r.10 = Some("0190a5d2-3f4e-7c1b-8f2a-1d2c3b4a5968".to_string());
        mirror_history(&mut log, &mut seen, &[r]);
        assert_eq!(log.entries[0].hist_id, Some(1));
        assert_eq!(
            log.entries[0].item_uuid.as_deref(),
            Some("0190a5d2-3f4e-7c1b-8f2a-1d2c3b4a5968")
        );
    }

    #[test]
    fn mirror_appends_new_rows_in_history_order() {
        let mut log = logger::Logger::new(10);
        let mut seen = 0;
        mirror_history(
            &mut log,
            &mut seen,
            &[row(1, "/a"), row(2, "/b"), row(3, "/c")],
        );
        let paths: Vec<&str> = log.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec!["/a", "/b", "/c"]);
        assert_eq!(seen, 3);
    }

    #[test]
    fn mirror_assigns_monotonic_ids_and_copies_fields() {
        let mut log = logger::Logger::new(10);
        let mut seen = 0;
        mirror_history(&mut log, &mut seen, &[row(7, "/a"), row(8, "/b")]);
        let ids: Vec<u64> = log.entries.iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![1, 2], "logger ids are its own, monotonic counter");
        let e = &log.entries[0];
        assert_eq!(e.ts, 70);
        assert_eq!(e.tool, "Proxy");
        assert_eq!(e.source, "proxy");
        assert_eq!(e.method, "GET");
        assert_eq!(e.host, "example.com");
        assert_eq!(e.port, 80);
        assert_eq!(e.status, "200");
        assert_eq!(e.req_len, 42);
        assert_eq!(e.resp_len, 128);
        assert_eq!(e.mime, "text/html");
    }

    #[test]
    fn second_call_with_same_rows_adds_nothing() {
        let mut log = logger::Logger::new(10);
        let mut seen = 0;
        let rows = [row(1, "/a"), row(2, "/b")];
        mirror_history(&mut log, &mut seen, &rows);
        mirror_history(&mut log, &mut seen, &rows);
        assert_eq!(log.len(), 2, "no duplicates on re-mirror");
        assert_eq!(seen, 2);

        // A later call only appends the ids that are new.
        mirror_history(
            &mut log,
            &mut seen,
            &[row(1, "/a"), row(2, "/b"), row(3, "/c")],
        );
        assert_eq!(log.len(), 3);
        assert_eq!(log.entries[2].path, "/c");
        assert_eq!(seen, 3);
    }

    #[test]
    fn mirror_skips_ids_below_seen_and_advances_past_gaps() {
        let mut log = logger::Logger::new(10);
        let mut seen = 5;
        mirror_history(
            &mut log,
            &mut seen,
            &[row(3, "/old"), row(6, "/new"), row(9, "/gap")],
        );
        let paths: Vec<&str> = log.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec!["/new", "/gap"]);
        assert_eq!(seen, 9);
    }

    /// The Logger's capture filter: an exchange it turns away never becomes
    /// a row, and is not looked at again on the next frame.
    #[test]
    fn the_capture_filter_keeps_exchanges_out_of_the_logger() {
        let mut app = App::new(net::Shared::in_memory());
        let push = |app: &App, id: u64, path: &str, status: &str| {
            app.shared.push_history(net::HistEntry {
                id,
                method: "GET".into(),
                host: "example.com".into(),
                port: 80,
                path: path.into(),
                status: status.into(),
                req_raw: format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n")
                    .into_bytes()
                    .into(),
                resp_raw: Some(
                    format!("HTTP/1.1 {status} X\r\nContent-Type: text/html\r\n\r\nhi")
                        .into_bytes()
                        .into(),
                ),
                ..Default::default()
            });
        };
        app.log.logger.capture.by_status_code.capture_4xx = false;
        push(&app, 1, "/ok", "200");
        push(&app, 2, "/missing", "404");
        app.sync_logger();
        let paths = |app: &App| -> Vec<String> {
            app.log
                .logger
                .entries
                .iter()
                .map(|e| e.path.clone())
                .collect()
        };
        assert_eq!(paths(&app), vec!["/ok"]);
        assert_eq!(app.log.seen, 2, "the turned-away row is not revisited");
        // Changing the filter applies to traffic from now on only.
        app.log.logger.capture = logger::CaptureFilter::default();
        push(&app, 3, "/gone", "410");
        app.sync_logger();
        assert_eq!(paths(&app), vec!["/ok", "/gone"]);
        // Switched off, the rules do nothing.
        app.log.logger.capture.by_status_code.capture_2xx = false;
        app.log.logger.capture.capture_enabled = false;
        push(&app, 4, "/again", "200");
        app.sync_logger();
        assert_eq!(paths(&app), vec!["/ok", "/gone", "/again"]);
    }

    /// #1666: a Scanner request listed in HTTP history is in the Logger
    /// once, as the Scanner's tool exchange; its history row is not
    /// mirrored as a second, Proxy row. A proxied exchange still is.
    #[test]
    fn a_scanner_request_in_history_is_in_the_logger_once() {
        let mut app = App::new(net::Shared::in_memory());
        {
            let _tool = net::tool_scope("Scanner");
            net::log_tool_exchange(
                &app.shared,
                &net::SendContext::capture(),
                "example.com",
                80,
                false,
                b"GET /scanned HTTP/1.1\r\nHost: example.com\r\n\r\n",
                &net::Upstream {
                    resp: Some(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nhi".to_vec()),
                    ..Default::default()
                },
            );
        }
        let scanned = app.shared.history.last().expect("listed in history");
        assert_eq!(scanned.source, net::HistSource::Scanner);
        app.shared.push_history(net::HistEntry {
            id: scanned.id + 1,
            method: "GET".into(),
            host: "example.com".into(),
            port: 80,
            path: "/browsed".into(),
            status: "200".into(),
            req_raw: b"GET /browsed HTTP/1.1\r\nHost: example.com\r\n\r\n"
                .to_vec()
                .into(),
            resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nhi".to_vec().into()),
            ..Default::default()
        });
        app.sync_logger();
        app.sync_logger();
        let rows: Vec<(String, String)> = app
            .log
            .logger
            .entries
            .iter()
            .map(|e| (e.tool.to_string(), e.path.clone()))
            .collect();
        assert_eq!(
            rows.iter().filter(|(_, path)| path == "/scanned").count(),
            1,
            "{rows:?}"
        );
        assert!(
            rows.contains(&("Scanner".to_string(), "/scanned".to_string())),
            "{rows:?}"
        );
        assert!(
            rows.contains(&("Proxy".to_string(), "/browsed".to_string())),
            "{rows:?}"
        );
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(
            app.log.seen,
            scanned.id + 1,
            "the mirror moved past both rows"
        );
    }

    #[test]
    fn mirror_respects_the_logger_cap() {
        let mut log = logger::Logger::new(2);
        let mut seen = 0;
        mirror_history(
            &mut log,
            &mut seen,
            &[row(1, "/a"), row(2, "/b"), row(3, "/c")],
        );
        let paths: Vec<&str> = log.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            vec!["/b", "/c"],
            "oldest evicted, seen still advanced"
        );
        assert_eq!(seen, 3);
    }

    #[test]
    fn response_mime_prefers_content_type_then_extension() {
        let mut entry = net::HistEntry {
            mime_memo: Default::default(),
            id: 1,
            ts: 0,
            item_uuid: None,
            method: "GET".into(),
            host: "example.com".into(),
            port: 80,
            https: false,
            path: "/a".into(),
            status: "200".into(),
            resp_len: 0,
            req_raw: b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"
                .to_vec()
                .into(),
            resp_raw: Some(
                b"HTTP/1.1 200 OK\r\nContent-Type: Application/JSON; charset=utf-8\r\n\r\n{}"
                    .to_vec()
                    .into(),
            ),
            note: None,
            highlight: None,
            audited: false,
            params: false,
            edited: false,
            orig_req: None,
            orig_resp: None,
            timing: None,
            extension: "bin".into(),
            title: String::new(),
            cookies: String::new(),
            listener_port: 8080,
            ip: String::new(),
            diffs: 0,
            source: Default::default(),
        };
        assert_eq!(response_mime(&entry), "application/json");
        entry.resp_raw = None;
        assert_eq!(
            response_mime(&entry),
            "bin",
            "falls back to the URL extension"
        );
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
