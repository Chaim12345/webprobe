//! Project persistence of the desktop app: the project as data
//! (`project_snapshot`), saving it, and restoring it into the running app.

use std::sync::atomic::Ordering;

use eframe::egui::{self, RichText, Ui};

use crate::App;
use crate::net;
use crate::project;
use crate::theme;
use crate::tools::{burp_options_json, hint};

fn project_rule(kind: &str, rule: &crate::rules::MrRule) -> project::ProjectRule {
    project::ProjectRule {
        enabled: rule.enabled,
        kind: kind.into(),
        match_text: rule.match_.clone(),
        replacement: rule.replacement.clone(),
        comment: rule.comment.clone(),
        is_regex: rule.is_regex,
    }
}

fn net_rule(rule: &project::ProjectRule) -> crate::rules::MrRule {
    crate::rules::MrRule {
        enabled: rule.enabled,
        match_: rule.match_text.clone(),
        replacement: rule.replacement.clone(),
        comment: rule.comment.clone(),
        is_regex: rule.is_regex,
        scope: crate::rules::MrScope::default_for(rule.kind != "response"),
    }
}

/// A stored history row back as a live entry (derived columns filled in).
fn attack_name(a: crate::intruder::AttackType) -> &'static str {
    match a {
        crate::intruder::AttackType::Sniper => "sniper",
        crate::intruder::AttackType::BatteringRam => "battering_ram",
        crate::intruder::AttackType::Pitchfork => "pitchfork",
        crate::intruder::AttackType::ClusterBomb => "cluster_bomb",
    }
}

fn attack_of(name: &str) -> Option<crate::intruder::AttackType> {
    match name {
        "sniper" => Some(crate::intruder::AttackType::Sniper),
        "battering_ram" => Some(crate::intruder::AttackType::BatteringRam),
        "pitchfork" => Some(crate::intruder::AttackType::Pitchfork),
        "cluster_bomb" => Some(crate::intruder::AttackType::ClusterBomb),
        _ => None,
    }
}

/// Top-level tool names for the project layout (same words as WEBPROBE_TAB).
const TAB_NAMES: [(&str, crate::ui::Tab); 17] = [
    ("dashboard", crate::ui::Tab::Dashboard),
    ("target", crate::ui::Tab::Target),
    ("proxy", crate::ui::Tab::Proxy),
    ("scanner", crate::ui::Tab::Scanner),
    ("intruder", crate::ui::Tab::Intruder),
    ("repeater", crate::ui::Tab::Repeater),
    ("sequencer", crate::ui::Tab::Sequencer),
    ("comparer", crate::ui::Tab::Comparer),
    ("logger", crate::ui::Tab::Logger),
    ("organizer", crate::ui::Tab::Organizer),
    ("sessions", crate::ui::Tab::Sessions),
    ("decoder", crate::ui::Tab::Decoder),
    ("search", crate::ui::Tab::Search),
    ("collaborator", crate::ui::Tab::Collaborator),
    ("extensions", crate::ui::Tab::Extensions),
    ("burp_ai", crate::ui::Tab::BurpAi),
    ("discover", crate::ui::Tab::Discover),
];

fn tab_name(t: crate::ui::Tab) -> &'static str {
    TAB_NAMES
        .iter()
        .find(|(_, x)| *x == t)
        .map(|(n, _)| *n)
        .unwrap_or("dashboard")
}

fn tab_of(name: &str) -> Option<crate::ui::Tab> {
    TAB_NAMES.iter().find(|(n, _)| *n == name).map(|(_, t)| *t)
}

/// Burp Pro keeps its project on disk as you work, so reopening it brings
/// back the history. WebProbe does the same with its project file: it is
/// restored at startup when present (main.rs) and saved every minute while
/// something changed, and on exit (App::on_exit).
/// Save the project and wait until it is on disk. The returned result
/// belongs to this call: it is this save's own write outcome, never
/// inferred from the shared results queue.
pub fn save_project(app: &mut App, quiet: bool) -> Result<(), String> {
    save_project_with(app, quiet, false)
}

/// Autosave: queue the save and return; the UI thread only takes the
/// snapshot (message bodies are shared handles), the project-save worker
/// writes it. Its result shows up through [`drain_save_results`].
pub fn autosave_project(app: &mut App) {
    // Queued; the result shows up through drain_save_results.
    let _ = save_project_with(app, true, true);
}

type SaveResult = (
    String,
    bool,
    Result<(), webprobe_core::project::ProjectError>,
);

fn save_results() -> &'static webprobe_core::sync::Mutex<Vec<SaveResult>> {
    static R: std::sync::OnceLock<webprobe_core::sync::Mutex<Vec<SaveResult>>> =
        std::sync::OnceLock::new();
    R.get_or_init(Default::default)
}

/// Report one finished save (status line, toasts). Used both for queued
/// background saves drained each frame and for blocking saves, whose caller
/// owns the result.
fn report_save_result(
    app: &mut App,
    target: &str,
    quiet: bool,
    result: &Result<(), webprobe_core::project::ProjectError>,
) {
    match result {
        Ok(()) => {
            app.proj.status = format!("saved {target}");
            if !quiet {
                crate::feedback::toast(
                    crate::feedback::Level::Success,
                    format!("Project saved to {target}"),
                );
            }
        }
        Err(e) => {
            app.proj.status = format!("save failed: {e}");
            crate::feedback::toast(crate::feedback::Level::Error, format!("Save failed: {e}"));
        }
    }
}

pub fn drain_save_results(app: &mut App) {
    let done = std::mem::take(&mut *save_results().lock());
    for (target, quiet, result) in done {
        report_save_result(app, &target, quiet, &result);
    }
}

/// The whole project as data, in memory (bodies are shared handles, so
/// this is cheap): what a save writes and what Settings works on.
pub fn project_snapshot(app: &mut App) -> project::ProjectData {
    let to_project_history = project::ProjectHistory::from_entry;
    // One Organizer lock for both fields below: two lock() temporaries in a
    // single struct expression keep the first guard alive until the end of
    // the statement, so the second lock deadlocks the same thread.
    let org = app.shared.organizer.lock();
    let crawl_items: Vec<project::ProjectHistory> = app
        .shared
        .crawl
        .items
        .snapshot()
        .iter()
        .map(to_project_history)
        .collect();
    let history = app
        .shared
        .history
        .snapshot()
        .iter()
        .map(to_project_history)
        .collect();
    // Each shared lock is taken and released in its own statement: in one
    // struct literal every guard would live to the end of the statement, so
    // a second lock of the same mutex deadlocked (scan_config, every save
    // hung) and holding ~17 locks at once risked lock-order deadlocks with
    // engine threads (issues -> tasks here, tasks -> issues in the runner).
    let locked_match_request = app
        .shared
        .mr_request
        .lock()
        .iter()
        .map(|r| project_rule("request", r))
        .collect();
    let locked_match_response = app
        .shared
        .mr_response
        .lock()
        .iter()
        .map(|r| project_rule("response", r))
        .collect();
    let locked_scope = app
        .shared
        .scope
        .lock()
        .iter()
        .map(|s| project::ProjectScope {
            enabled: s.enabled,
            include: s.include,
            pattern: s.pattern.clone(),
            is_regex: s.is_regex,
        })
        .collect();
    let locked_cookie_jar = Some(project::ProjectCookieJar::from_jar(
        &app.shared.session.cookie_jar.lock(),
    ));
    let locked_intercept_rules = Some(app.shared.intercept.rules.lock().rules().to_vec());
    let locked_session_rules = app
        .shared
        .session
        .rules
        .lock()
        .iter()
        .map(|s| project::ProjectSessionRule {
            enabled: s.enabled,
            name: s.name.clone(),
            action: s.action.clone(),
            match_text: s.host_match.clone(),
            value: s.value.clone(),
            tools: s.tools.clone(),
            check: s.check.clone(),
            check_invalid_on_match: s.check_invalid_on_match,
        })
        .collect();
    let locked_macros = app
        .shared
        .session
        .macros
        .lock()
        .iter()
        .map(|m| project::ProjectMacro {
            name: m.name.clone(),
            request: m.request.clone(),
        })
        .collect();
    let locked_repeaters = app
        .shared
        .repeaters
        .lock()
        .iter()
        .map(|r| project::ProjectRepeater {
            name: r.name.clone(),
            host: r.host.clone(),
            port: r.port,
            https: r.https,
            request: r.request.clone(),
            response: project::ProjectRepeater::encode_response(r.response.as_deref()).0,
            response_b64: project::ProjectRepeater::encode_response(r.response.as_deref()).1,
            request_body_b64: app
                .repeater
                .body_of(r.id, &r.request)
                .map(|b| webprobe_core::util::b64_encode(&b)),
            result_line: r.result_line.clone(),
        })
        .collect();
    // R-12: the Repeater groups, members as positions in the saved tab list.
    let locked_rep_groups = {
        let order: Vec<u64> = app.shared.repeaters.lock().iter().map(|r| r.id).collect();
        webprobe_core::send_group::to_project(&app.rep_groups, &order)
    };
    // AR-05: live passive audits run on their own thread. Give the queued
    // ones a moment, so a save right after the last response holds its
    // issues; bounded, because this runs on the UI thread.
    net::live_audit(&app.shared).wait_idle(std::time::Duration::from_millis(300));
    let locked_issues = app
        .shared
        .issues
        .lock()
        .iter()
        .map(project::ProjectIssue::from_issue)
        .collect();
    let locked_websockets = app.shared.ws.history.with_rows(|rows| {
        rows.iter()
            .map(project::ProjectWebsocket::from_entry)
            .collect()
    });
    let locked_upstream = app.shared.egress.upstream.lock().clone();
    let locked_upstream_rules = app.shared.egress.rules.lock().clone();
    let locked_site_links = app.shared.crawl.links.lock().iter().cloned().collect();
    let scan_cfg = webprobe_core::scan_config::shared_config(&app.shared)
        .lock()
        .clone();
    let mut locked_scanner = project::ProjectScanner {
        speed: app.shared.scan_cfg.speed.load(Ordering::SeqCst),
        accuracy: app.shared.scan_cfg.accuracy.load(Ordering::SeqCst),
        extra_checks: app.shared.scan_cfg.extra_checks.load(Ordering::SeqCst),
        concurrency: Some(app.shared.scan_cfg.concurrency())
            .filter(|n| *n != net::DEFAULT_SCAN_CONCURRENCY),
        ..Default::default()
    };
    scan_cfg.save_into(&mut locked_scanner);
    locked_scanner.library = crate::scan_library_ui::project_entries(app);
    locked_scanner.library_selection = app.dash.scan_lib.launch.clone();
    let locked_proxy = project::ProjectProxy {
        listeners: net::listener_specs(&app.shared)
            .into_iter()
            .map(|l| project::ProjectListener {
                bind: l.bind,
                port: l.port,
                http2: l.http2,
            })
            .collect(),
        ws_intercept_client: app.shared.ws.intercept_client.load(Ordering::SeqCst),
        ws_intercept_server: app.shared.ws.intercept_server.load(Ordering::SeqCst),
        redirects: {
            let mut v: Vec<(u16, String, u16)> = app
                .shared
                .listen
                .redirects
                .lock()
                .iter()
                .map(|(lp, (h, p))| (*lp, h.clone(), *p))
                .collect();
            v.sort();
            v
        },
        response_rules: Some(app.shared.intercept.response_rules.lock().rules().clone()),
        tls_pass_through: app.shared.egress.tls_bypass.lock().clone(),
        streaming_responses: app.shared.streaming.lock().clone(),
        listener_http2: app.shared.listen.http2.load(Ordering::SeqCst),
        http2_enabled: webprobe_core::scan_config::shared_config(&app.shared)
            .lock()
            .http
            .http2_enabled,
        http1_keep_alive: app.shared.conn.keep_alive.load(Ordering::SeqCst),
        ws_match_replace_rules: app.shared.ws.rules.lock().rules().to_vec(),
        ws_match_replace_disable_out_of_scope: app
            .shared
            .ws
            .rules_in_scope_only
            .load(Ordering::SeqCst),
        ws_intercept_in_scope_only: app.shared.ws.intercept_in_scope.load(Ordering::SeqCst),
        strip_sec_websocket_extensions: app.shared.ws.strip_extensions.load(Ordering::SeqCst),
    };
    let locked_tasks = project::ProjectTasks {
        live_passive_crawl: app.shared.crawl.capture.load(Ordering::SeqCst),
        live_audit: app.shared.scan_cfg.enabled.load(Ordering::SeqCst),
        scans: project::ProjectScanTask::save_all(&app.shared.tasks.lock()),
    };
    project::ProjectData {
        version: project::PROJECT_VERSION,
        saved_at: crate::util::now_secs(),
        history,
        match_request: locked_match_request,
        match_response: locked_match_response,
        scope: locked_scope,
        cookie_jar: locked_cookie_jar,
        intercept_rules: locked_intercept_rules,
        session_rules: locked_session_rules,
        macros: locked_macros,
        repeaters: locked_repeaters,
        repeater_groups: locked_rep_groups,
        issues: locked_issues,
        websockets: locked_websockets,
        upstream: locked_upstream,
        upstream_rules: locked_upstream_rules,
        listener_port: app.shared.listen.proxy_port.load(Ordering::SeqCst),
        appearance: {
            let (palette, density, font_scale) = crate::theme::appearance();
            project::Appearance {
                palette: palette.label().into(),
                density: density.label().into(),
                font_scale,
            }
        },
        logger: app
            .log
            .logger
            .entries
            .iter()
            .map(|e| project::ProjectLoggerEntry {
                id: e.id,
                timestamp: e.ts,
                tool: e.tool.clone(),
                method: e.method.clone(),
                host: e.host.clone(),
                port: e.port,
                https: e.https,
                path: e.path.clone(),
                status: e.status.clone(),
                request: String::new(),
                response: None,
                note: (!e.note.is_empty()).then(|| e.note.clone()),
                highlight: e.highlight,
                req_len: e.req_len,
                resp_len: e.resp_len,
                mime: e.mime.clone(),
            })
            .collect(),
        organizer: org
            .items
            .iter()
            .map(|o| project::ProjectOrganizerItem {
                id: o.id,
                timestamp: o.created,
                title: o.name.clone(),
                host: String::new(),
                path: String::new(),
                request: o.request.clone(),
                response: Some(o.response.clone()),
                comment: o.note.clone(),
                collection: o.collection,
                status: o.status.name().into(),
                highlight: o.highlight,
            })
            .collect(),
        organizer_collections: org
            .collections
            .iter()
            .map(|c| project::ProjectOrganizerCollection {
                id: c.id,
                name: c.name.clone(),
                description: c.description.clone(),
            })
            .collect(),
        intruder: project::ProjectIntruder {
            attack: attack_name(app.intr.attack).into(),
            host: String::new(),
            port: 0,
            https: app.intr.https,
            base_request: app.intr.req.clone(),
            payload_sets: app.intr.sets.clone(),
            results: Vec::new(),
        },
        decoder: project::ProjectDecoder {
            input: app.decoder.input.clone(),
            output: app.decoder.output.clone(),
            steps: Vec::new(),
        },
        crawl_items,
        site_links: locked_site_links,
        scanner: locked_scanner,
        extension_data: webprobe_core::ext_host::with_host(&app.shared, |h| h.data_to_save()),
        proxy: locked_proxy,
        tasks: locked_tasks,
        layout: project::ProjectLayout {
            tab: tab_name(app.tab).into(),
            proxy_sub: Some(app.proxy_sub),
            target_sub: Some(app.target.sub),
            target_view: Some(app.target.view),
            intruder_sub: Some(app.intr.sub),
            sequencer_sub: Some(app.sequencer.sub),
            dashboard_task: Some(app.dash.task),
            dock: Some(app.detail.dock_sel),
            split_detail: Some(app.detail.split),
            rep_split: Some(app.repeater.split),
            map_split: Some(app.target.map_split),
            repeater_tab: Some(app.repeater.sel),
        },
        editors: project::ProjectEditors {
            intruder_target: app.intr.target.clone(),
            comparer_items: app.comparer.items.clone(),
            comparer_raws: app.comparer.saved_raws(),
            macro_name: app.macro_name.clone(),
            macro_request: app.macro_request.clone(),
            sequencer_manual: app.sequencer.manual.clone(),
        },
        // Target rows are derived from history + crawl items. Collaborator
        // interactions belong to the server session; its settings are kept.
        collaborator: project::ProjectCollaborator {
            server: Some(app.collab_state.remote_choice.clone()),
            poll_secs: Some(app.collab_state.poll_secs()),
            retention_secs: Some(app.collab_state.retention_secs()),
            ..Default::default()
        },
        ca_fingerprint: Some(app.shared.mitm.ca_fingerprint()),
        ..project::ProjectData::default()
    }
}

/// Every background save goes through the single project-save worker, in
/// order, so an older snapshot can never land after a newer one. A blocking
/// save first lets the queued snapshots land, then writes inline: its
/// completion is the write's own return value. It must not wait on a worker
/// callback, because the worker may replace a still-waiting same-path
/// snapshot and drop its `done` (see project::save_in_background).
fn save_project_with(app: &mut App, quiet: bool, background: bool) -> Result<(), String> {
    // J-02: while the crash-recovery prompt is open, autosave (and the save
    // on exit) must not overwrite the project the user may want back; the
    // new session goes to a per-process temporary file instead.
    let target = if quiet && app.eng.suppress_autosave {
        crate::recovery::temporary_project_path(&std::env::temp_dir(), std::process::id(), 0)
            .display()
            .to_string()
    } else {
        app.proj.path.clone()
    };
    let data = project_snapshot(app);
    if background {
        let reported = target.clone();
        project::save_in_background(
            std::path::PathBuf::from(&target),
            data,
            Box::new(move |result| save_results().lock().push((reported, quiet, result))),
        );
        return Ok(());
    }
    // Older queued snapshots land first, then this save writes inline. The
    // UI already blocked in wait_for_saves until the write finished, so the
    // blocking window is unchanged; only the thread the write runs on moves.
    project::wait_for_saves();
    let path = std::path::PathBuf::from(&target);
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| project::save(&path, &data)))
            .unwrap_or_else(|_| Err(project::ProjectError::SavePanicked { path: path.clone() }));
    report_save_result(app, &target, quiet, &result);
    result.map_err(|e| e.to_string())
}

/// End the work the outgoing session started: the Intruder attack (its
/// results go with it), Sequencer's live capture, a content discovery
/// session, Repeater sends, WebSocket Repeater connections, a site map
/// comparison and its scans (AR-06).
fn stop_session_work(app: &mut App) {
    crate::intruder_ui::stop(app);
    app.intr.x.run = None;
    app.intr.results_open = false;
    app.intr.row_sel = None;
    if let Some(stop) = app.sequencer.live_stop.take() {
        stop.store(true, Ordering::SeqCst);
    }
    if let Some(run) = app.eng.discovery.run.take() {
        run.stop.store(true, Ordering::SeqCst);
    }
    clear_session_tools(app);
    // Repeater: a send or a group send in flight is abandoned (a late
    // response is dropped), and WebSocket Repeater's connections, whose
    // tabs are about to go, are closed.
    app.shared.rep.cancel();
    crate::repeater_groups::cancel(app);
    for session in webprobe_core::ws_repeater::sessions(&app.shared) {
        webprobe_core::ws_repeater::close(&session);
    }
    app.eng.compare.stop();
    // Scan tasks still open are dropped in favour of the project's, and a
    // scan in flight is told to stop and given a moment to: what it finds
    // after the switch would land in the new project's issue list.
    let open: Vec<u64> = app
        .shared
        .tasks
        .lock()
        .iter()
        .filter(|t| t.state.is_open())
        .map(|t| t.id)
        .collect();
    for id in open {
        crate::tasks::cancel(&app.shared, id);
    }
    if app.shared.scan.is_busy() {
        app.shared.scan.stop.store(true, Ordering::SeqCst);
        app.shared.scan.paused.store(false, Ordering::SeqCst);
        if !app.shared.scan.wait_idle(Some(SCAN_STOP_WAIT)) {
            app.shared
                .log("Project switch: a scan was still stopping when the project was replaced");
        }
    }
}

/// What the outgoing session left in tools the project file does not hold:
/// it belongs to that project's traffic and must not show up in the next.
/// Tool settings (capture limit, the assistant's endpoint) stay.
fn clear_session_tools(app: &mut App) {
    // Sequencer: the requests sent to it, the captured tokens, the analysis.
    let seq = &mut app.sequencer;
    seq.requests.clear();
    seq.req_sel = None;
    seq.live_buf = None;
    seq.samples.clear();
    seq.stats = None;
    seq.report = None;
    seq.bits = None;
    seq.status.clear();
    seq.field.clear();
    seq.custom.clear();
    // The assistant: the conversation and a prompt built from a message.
    app.ai.messages.lock().clear();
    app.ai.input.clear();
    // What the live passive audit remembers across responses is per
    // project: the forms seen (password tracking), the scripts analysed,
    // and the unique locations counted against the audit's cap. Left in
    // place, a busy project used up the next one's cap.
    app.shared.passive.clear();
    app.shared.scan_cfg.locations.lock().clear();
    // Applied Bambda filters and columns are verdicts on the old rows.
    app.bambdas.tables.reset_all();
    // Search results point into the old history.
    app.search.results.clear();
    // A site map comparison is of the old site map: stopped, then gone.
    app.eng.compare.stop();
    app.eng.compare = Default::default();
}

/// How long a project switch waits for a running scan to stop. The window
/// is frozen meanwhile, so this is short; a scan stuck in a slow request
/// is left to end on its own.
const SCAN_STOP_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// Put loaded project data into the running app. With `content` false
/// (Settings > Restore defaults, settings import) only settings change:
/// history, issues, Repeater tabs, scan tasks and editors are left as they
/// are, so traffic that arrived meanwhile is never rolled back.
pub fn apply_project(app: &mut App, data: &project::ProjectData, content: bool) {
    // Another project's messages must not stay held for this one, and what
    // it was running must not keep sending into this one.
    if content {
        net::intercept_release_all(&app.shared, false);
        stop_session_work(app);
    }
    if content {
        app.shared
            .history
            .replace_all(data.history.iter().map(|h| h.to_entry()));
    }
    let request_rules: Vec<_> = data
        .match_request
        .iter()
        .filter(|r| r.kind == "request")
        .map(net_rule)
        .collect();
    *app.shared.mr_request.lock() =
        std::sync::Arc::new(webprobe_core::rules::CompiledMrRules::new(request_rules));
    let response_rules: Vec<_> = data
        .match_response
        .iter()
        .filter(|r| r.kind == "response")
        .map(net_rule)
        .collect();
    *app.shared.mr_response.lock() =
        std::sync::Arc::new(webprobe_core::rules::CompiledMrRules::new(response_rules));
    *app.shared.scope.lock() = data
        .scope
        .iter()
        .map(|s| net::ScopeRule {
            enabled: s.enabled,
            include: s.include,
            pattern: s.pattern.clone(),
            is_regex: s.is_regex,
        })
        .collect::<Vec<_>>()
        .into();
    *app.shared.session.cookie_jar.lock() = data
        .cookie_jar
        .as_ref()
        .map(|j| j.to_jar())
        .unwrap_or_default();
    *app.shared.intercept.rules.lock() = crate::intercept_rules::CompiledInterceptRules::new(
        data.intercept_rules
            .clone()
            .unwrap_or_else(crate::intercept_rules::defaults),
    );
    *app.shared.session.rules.lock() = data
        .session_rules
        .iter()
        .map(|s| net::SessionRule {
            enabled: s.enabled,
            name: s.name.clone(),
            action: s.action.clone(),
            host_match: s.match_text.clone(),
            value: s.value.clone(),
            tools: s.tools.clone(),
            check: s.check.clone(),
            check_invalid_on_match: s.check_invalid_on_match,
        })
        .collect();
    *app.shared.session.macros.lock() = data
        .macros
        .iter()
        .map(|m| net::Macro {
            name: m.name.clone(),
            request: m.request.clone(),
        })
        .collect();
    if content {
        // AR-09: a captured binary body is sent as captured again, and each
        // tab keeps its own (two tabs can share one lossy text).
        let mut bodies = std::collections::HashMap::new();
        *app.shared.repeaters.lock() = data
            .repeaters
            .iter()
            .map(|r| {
                let id = app.shared.rep.new_tab_id();
                r.restore_request_body();
                if let Some(body) = webprobe_core::util::binary_body_of(r.request.as_bytes()) {
                    bodies.insert(id, body);
                }
                (id, r)
            })
            .map(|(id, r)| net::RepTab {
                id,
                name: r.name.clone(),
                host: r.host.clone(),
                port: r.port,
                https: r.https,
                request: r.request.clone(),
                response: r.response_bytes(),
                result_line: r.result_line.clone(),
                history: Vec::new(),
                response_sources: Vec::new(),
                hist_pos: 0,
                ws: None,
            })
            .collect();
        app.repeater.bodies = bodies;
        // R-12: the project's groups over the tabs' fresh ids.
        let fresh: Vec<u64> = app.shared.repeaters.lock().iter().map(|r| r.id).collect();
        app.rep_groups =
            webprobe_core::send_group::from_project(&data.repeater_groups, &fresh, || {
                app.shared.rep.new_tab_id()
            });
        *app.shared.issues.lock() = data
            .issues
            .iter()
            .map(project::ProjectIssue::to_issue)
            .collect();
        // Cross-response passive state belongs to the project it was built in.
        app.shared.passive.clear();
        // Montoya extensions get this project's extensionData().
        webprobe_core::ext_host::with_host(&app.shared, |h| {
            h.restore_data(data.extension_data.clone());
        });
        app.shared.ws.history.set_all(
            data.websockets
                .iter()
                .map(project::ProjectWebsocket::to_entry)
                .collect(),
        );
    }
    *app.shared.egress.upstream.lock() = data.upstream.clone();
    *app.shared.egress.rules.lock() = data.upstream_rules.clone();
    // An explicit WEBPROBE_PORT (QA runs, a second instance) wins
    // over the port saved in the project.
    if std::env::var_os("WEBPROBE_PORT").is_none()
        && data.listener_port != app.shared.listen.proxy_port.load(Ordering::SeqCst)
    {
        app.shared
            .listen
            .proxy_port
            .store(data.listener_port, Ordering::SeqCst);
        app.shared.listen.restart.store(true, Ordering::SeqCst);
    }
    // M-05: apply the persisted appearance.
    crate::theme::set_appearance(
        crate::theme::Palette::parse(&data.appearance.palette),
        crate::theme::Density::parse(&data.appearance.density),
        data.appearance.font_scale,
    );
    restore_j01_sections(app, data, content);
    // The traffic in this project was intercepted under another CA:
    // browsers trusting only the current CA will reject the old one's
    // certificates, and evidence refers to a different CA.
    if let Some(fp) = data
        .ca_fingerprint
        .as_ref()
        .filter(|fp| **fp != app.shared.mitm.ca_fingerprint())
    {
        let msg = format!(
            "This project was recorded with a different CA certificate ({}…); the current CA is {}…",
            &fp[..fp.len().min(23)],
            &app.shared.mitm.ca_fingerprint()[..23]
        );
        app.shared.log(&msg);
        crate::feedback::toast(crate::feedback::Level::Info, msg);
    }
    // Ids handed out after the restore must not collide with restored ones.
    // Each list has its own counter; older project files kept one shared
    // counter, so every list is recounted from its own rows (migration).
    {
        let history_max = app
            .shared
            .history
            .with_rows(|h| h.iter().map(|e| e.id).max())
            .unwrap_or(0);
        app.shared
            .ids
            .next_id
            .fetch_max(history_max + 1, Ordering::SeqCst);
        let crawl_max = app
            .shared
            .crawl
            .items
            .with_rows(|h| h.iter().map(|e| e.id).max())
            .unwrap_or(0);
        app.shared
            .ids
            .next_crawl
            .fetch_max(crawl_max + 1, Ordering::SeqCst);
        let issue_max = app
            .shared
            .issues
            .lock()
            .iter()
            .map(|i| i.id)
            .max()
            .unwrap_or(0);
        app.shared
            .ids
            .next_issue
            .fetch_max(issue_max + 1, Ordering::SeqCst);
        let ws_max = app
            .shared
            .ws
            .history
            .with_rows(|rows| rows.iter().map(|w| w.id).max())
            .unwrap_or(0);
        app.shared
            .ws
            .next_id
            .fetch_max(ws_max + 1, Ordering::SeqCst);
    }
    app.target.map_cache_len = usize::MAX;
}

pub fn restore_project(app: &mut App, quiet: bool) {
    match project::load(std::path::Path::new(&app.proj.path)) {
        Ok(data) => {
            apply_project(app, &data, true);
            app.proj.status = format!("restored {}", app.proj.path);
            if !quiet {
                crate::feedback::toast(
                    crate::feedback::Level::Success,
                    format!("Project restored from {}", app.proj.path),
                );
            }
        }
        Err(e) => app.proj.status = format!("restore failed: {e}"),
    }
}

/// J-01 sections: crawl items, scanner / proxy / task settings, layout and
/// editor buffers, Logger, Organizer, Intruder and Decoder state. Sections
/// missing from older files come back as defaults; layout fields that were
/// never saved (None) leave the current UI alone.
/// Sections of a project beyond the core lists. With `content` false only
/// settings are applied: recorded traffic, tasks, editors and layout stay.
fn restore_j01_sections(app: &mut App, data: &project::ProjectData, content: bool) {
    if content {
        app.shared
            .crawl
            .items
            .replace_all(data.crawl_items.iter().map(|h| h.to_entry()));
        *app.shared.crawl.links.lock() = data.site_links.iter().cloned().collect();
    }
    let cs = &data.collaborator;
    if let Some(server) = cs.server.as_ref().filter(|s| !s.trim().is_empty()) {
        app.collab_state.remote_choice = server.clone();
    }
    if let Some(secs) = cs.poll_secs {
        app.collab_state.set_poll_secs(secs);
    }
    if let Some(secs) = cs.retention_secs {
        app.collab_state.set_retention_secs(secs);
    }
    let s = &data.scanner;
    *webprobe_core::scan_config::shared_config(&app.shared).lock() =
        crate::scan_config::ScanConfig::from_saved(s);
    app.shared
        .scan_cfg
        .speed
        .store(s.speed.min(2), Ordering::SeqCst);
    app.shared
        .scan_cfg
        .accuracy
        .store(s.accuracy.min(2), Ordering::SeqCst);
    app.shared
        .scan_cfg
        .extra_checks
        .store(s.extra_checks, Ordering::SeqCst);
    app.shared.scan_cfg.concurrency.store(
        s.concurrency
            .unwrap_or(net::DEFAULT_SCAN_CONCURRENCY)
            .clamp(1, net::MAX_SCAN_CONCURRENCY),
        Ordering::SeqCst,
    );
    let (library, selection) = (s.library.clone(), s.library_selection.clone());
    crate::scan_library_ui::load_project_entries(app, &library, &selection);
    app.shared
        .ws
        .intercept_client
        .store(data.proxy.ws_intercept_client, Ordering::SeqCst);
    *app.shared.streaming.lock() = data.proxy.streaming_responses.clone();
    app.shared
        .listen
        .http2
        .store(data.proxy.listener_http2, Ordering::SeqCst);
    webprobe_core::scan_config::shared_config(&app.shared)
        .lock()
        .http
        .http2_enabled = data.proxy.http2_enabled;
    app.shared
        .conn
        .keep_alive
        .store(data.proxy.http1_keep_alive, Ordering::SeqCst);
    *app.shared.ws.rules.lock() =
        webprobe_core::ws_rules::CompiledWsRules::new(data.proxy.ws_match_replace_rules.clone());
    app.shared.ws.rules_in_scope_only.store(
        data.proxy.ws_match_replace_disable_out_of_scope,
        Ordering::SeqCst,
    );
    app.shared
        .ws
        .intercept_in_scope
        .store(data.proxy.ws_intercept_in_scope_only, Ordering::SeqCst);
    app.shared
        .ws
        .strip_extensions
        .store(data.proxy.strip_sec_websocket_extensions, Ordering::SeqCst);
    app.shared
        .ws
        .intercept_server
        .store(data.proxy.ws_intercept_server, Ordering::SeqCst);
    *app.shared.intercept.response_rules.lock() = crate::net::CompiledResponseInterceptRules::new(
        data.proxy.response_rules.clone().unwrap_or_default(),
    );
    *app.shared.egress.tls_bypass.lock() = data.proxy.tls_pass_through.clone();
    *app.shared.listen.redirects.lock() = data
        .proxy
        .redirects
        .iter()
        .map(|(lp, h, p)| (*lp, (h.clone(), *p)))
        .collect();
    let specs: Vec<net::ListenerSpec> = data
        .proxy
        .listeners
        .iter()
        .map(|l| net::ListenerSpec {
            bind: l.bind.clone(),
            port: l.port,
            http2: l.http2,
        })
        .collect();
    if specs != net::listener_specs(&app.shared)
        && let Err(e) = net::set_listeners(&app.shared, specs)
    {
        app.shared
            .log(&format!("Project listeners not restored: {e}"));
    }
    app.shared
        .crawl
        .capture
        .store(data.tasks.live_passive_crawl, Ordering::SeqCst);
    app.shared
        .scan_cfg
        .enabled
        .store(data.tasks.live_audit, Ordering::SeqCst);
    if !content {
        return;
    }
    // The issue list is replaced: which scan found what goes with it.
    crate::scan::clear_issue_owners(&app.shared);
    // The old session's tasks were cancelled in `stop_session_work`.
    app.shared.tasks.lock().clear();
    project::ProjectScanTask::restore_all(&data.tasks.scans, &app.shared);
    let l = &data.layout;
    // QA launch hooks (main.rs) win over the saved layout.
    if std::env::var_os("WEBPROBE_TAB").is_none()
        && let Some(t) = tab_of(&l.tab)
    {
        app.tab = t;
    }
    if std::env::var_os("WEBPROBE_PROXY_SUB").is_none()
        && let Some(v) = l.proxy_sub
    {
        app.proxy_sub = v.min(4);
    }
    if let Some(v) = l.target_sub {
        app.target.sub = v.min(2);
    }
    if let Some(v) = l.target_view {
        app.target.view = v.min(1);
    }
    if let Some(v) = l.intruder_sub {
        app.intr.sub = v;
    }
    if let Some(v) = l.sequencer_sub {
        app.sequencer.sub = v;
    }
    if let Some(v) = l.dashboard_task {
        app.dash.task = v.min(2);
    }
    if let Some(v) = l.dock {
        app.detail.dock_sel = v.min(2);
    }
    if let Some(v) = l.split_detail {
        app.detail.split = v.clamp(80.0, 2000.0);
    }
    if let Some(v) = l.rep_split {
        app.repeater.split = v.clamp(0.15, 0.85);
    }
    if let Some(v) = l.map_split {
        app.target.map_split = v.clamp(0.15, 0.85);
    }
    if let Some(v) = l.repeater_tab {
        app.repeater.sel = v;
    }
    let ed = &data.editors;
    app.intr.target = ed.intruder_target.clone();
    app.comparer
        .set_items_with_raws(ed.comparer_items.clone(), &ed.comparer_raws);
    if !ed.macro_name.is_empty() {
        app.macro_name = ed.macro_name.clone();
    }
    if !ed.macro_request.is_empty() {
        app.macro_request = ed.macro_request.clone();
    }
    app.sequencer.manual = ed.sequencer_manual.clone();
    // Intruder and Decoder buffers.
    if let Some(a) = attack_of(&data.intruder.attack) {
        app.intr.attack = a;
    }
    app.intr.req = data.intruder.base_request.clone();
    app.intr.https = data.intruder.https;
    app.intr.sets = if data.intruder.payload_sets.is_empty() {
        vec![String::new()]
    } else {
        data.intruder.payload_sets.clone()
    };
    app.intr.set_sel = 0;
    app.decoder.input = data.decoder.input.clone();
    app.decoder.output = data.decoder.output.clone();
    // Organizer.
    let mut org = app.shared.organizer.lock();
    org.items = data
        .organizer
        .iter()
        .map(|o| crate::organizer::OrganizerItem {
            id: o.id,
            name: o.title.clone(),
            note: o.comment.clone(),
            request: o.request.clone(),
            response: o.response.clone().unwrap_or_default(),
            created: o.timestamp,
            collection: o.collection,
            status: crate::organizer::Status::from_name(&o.status),
            highlight: o.highlight,
        })
        .collect();
    org.collections = data
        .organizer_collections
        .iter()
        .map(|c| crate::organizer::Collection {
            id: c.id,
            name: c.name.clone(),
            description: c.description.clone(),
        })
        .collect();
    org.next_collection_id = org.collections.iter().map(|c| c.id).max().unwrap_or(0) + 1;
    org.repair_collections();
    org.next_id = org.items.iter().map(|i| i.id).max().unwrap_or(0) + 1;
    drop(org);
    app.org.sel = None;
    // Logger: replace even an empty saved list, otherwise rows from the
    // previous project survive. Reset body-retention bookkeeping as well.
    {
        app.log.logger = crate::logger::Logger::new(app.log.logger.cap);
        app.log.logger.entries = data
            .logger
            .iter()
            .map(|e| crate::logger::LogEntry {
                id: e.id,
                ts: e.timestamp,
                tool: e.tool.clone(),
                method: e.method.clone(),
                host: e.host.clone(),
                port: e.port,
                path: e.path.clone(),
                status: e.status.clone(),
                req_len: e.req_len,
                resp_len: e.resp_len,
                mime: e.mime.clone(),
                source: String::new(),
                https: e.https,
                note: e.note.clone().unwrap_or_default(),
                highlight: e.highlight,
                ..Default::default()
            })
            .collect();
        app.log.logger.next_id = app
            .log
            .logger
            .entries
            .iter()
            .map(|e| e.id)
            .max()
            .unwrap_or(0)
            + 1;
        app.log.seen = app
            .shared
            .history
            .with_rows(|h| h.iter().map(|e| e.id).max())
            .unwrap_or(0);
        app.log.sel = None;
    }
}

pub fn project_controls(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Project file")
                .size(12.0)
                .color(theme::ink_faint()),
        );
        ui.add(
            egui::TextEdit::singleline(&mut app.proj.path)
                .desired_width(330.0)
                .font(egui::TextStyle::Monospace),
        );
        if ui.button("Save project").clicked() {
            let _ = save_project(app, false);
        }
        if ui.button("Restore project").clicked() {
            restore_project(app, false);
        }
    });
    if !app.proj.status.is_empty() {
        hint(ui, &app.proj.status);
    }
    burp_options_json(app, ui);
}
