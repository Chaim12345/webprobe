//! Project persistence of the desktop app: the project as data
//! (`project_snapshot`), saving it, and restoring it into the running app.

use crate::intruder_ui::{attack_name, attack_of};

use std::sync::atomic::Ordering;

use eframe::egui::{self, Ui};

use crate::App;
use crate::net;
use crate::project;
use crate::tools::{burp_options_json, hint};
use webprobe_core::history::Prepared;

/// Top-level tool names for the project layout (same words as WEBPROBE_TAB).
const TAB_NAMES: [(&str, crate::nav::Tab); 18] = [
    ("dashboard", crate::nav::Tab::Dashboard),
    ("target", crate::nav::Tab::Target),
    ("proxy", crate::nav::Tab::Proxy),
    ("scanner", crate::nav::Tab::Scanner),
    ("intruder", crate::nav::Tab::Intruder),
    ("repeater", crate::nav::Tab::Repeater),
    ("sequencer", crate::nav::Tab::Sequencer),
    ("comparer", crate::nav::Tab::Comparer),
    ("logger", crate::nav::Tab::Logger),
    ("organizer", crate::nav::Tab::Organizer),
    ("sessions", crate::nav::Tab::Sessions),
    ("decoder", crate::nav::Tab::Decoder),
    ("search", crate::nav::Tab::Search),
    ("collaborator", crate::nav::Tab::Collaborator),
    ("extensions", crate::nav::Tab::Extensions),
    ("burp_ai", crate::nav::Tab::BurpAi),
    ("discover", crate::nav::Tab::Discover),
    ("api", crate::nav::Tab::Api),
];

fn tab_name(t: crate::nav::Tab) -> &'static str {
    TAB_NAMES
        .iter()
        .find(|(_, x)| *x == t)
        .map(|(n, _)| *n)
        .unwrap_or("dashboard")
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

/// "Save project" for the session's own file: queued as the autosave is, and
/// said when it is on disk. What the autosave does not write to is written
/// here and now.
///
/// The error is of a save that did not begin; one that fails later is
/// reported by [`drain_save_results`].
pub fn save_own_project(app: &mut App, quiet: bool) -> Result<(), String> {
    let now = app.proj.load_failed
        || app.proj.restoring_at_start()
        || project::hold::is_refused(std::path::Path::new(&app.proj.path));
    app.proj.status = format!("saving {}...", app.proj.path);
    save_project_with(app, quiet, !now)
}

/// Autosave: queue the save and return; the UI thread only takes the
/// snapshot (message bodies are shared handles), the project-save worker
/// writes it. Its result shows up through [`drain_save_results`].
pub fn autosave_project(app: &mut App) {
    // Queued; the result shows up through drain_save_results.
    let _ = save_project_with(app, true, true);
}

/// #1771: while the session belongs to a project that is saved by itself,
/// what is recorded between two saves goes to the log beside its file.
/// Called every frame; does something when the project changed.
pub fn keep_recovery_log(app: &mut App) {
    use project::recovery_log as log;
    let kept = log::project(&app.shared);
    // Attached to a team server, the server holds the project.
    if app.proj.team.is_some() {
        if kept.is_some() {
            log::stop(&app.shared);
        }
        return;
    }
    if !crate::autosave_enabled()
        || app.proj.path.is_empty()
        || app.proj.chooser.open
        || app.proj.load_failed
        || app.proj.restoring_at_start()
        || app.eng.suppress_autosave
    {
        return;
    }
    let file = std::path::Path::new(&app.proj.path);
    if kept.as_deref() == Some(file) || app.proj.log_refused.as_deref() == Some(file) {
        return;
    }
    let known = std::mem::take(&mut app.proj.restored);
    if let Err(e) = log::start(&app.shared, file, known) {
        // Said once, not every frame.
        app.proj.log_refused = Some(file.to_path_buf());
        app.shared.log(&e.to_string());
        if project::hold::is_refused(std::path::Path::new(&app.proj.path)) {
            crate::feedback::toast(crate::feedback::Level::Warn, e.to_string());
        }
    }
}

type SaveResult = (
    String,
    bool,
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
    keys_written: bool,
    result: &Result<(), webprobe_core::project::ProjectError>,
) {
    match result {
        Ok(()) => {
            app.proj.status = format!("saved {target}");
            // Issue #571: say it every time keys went into the file. #698 f:
            // the written snapshot decides, not the live opt-in toggle.
            if keys_written {
                crate::feedback::toast(
                    crate::feedback::Level::Warn,
                    "This project file holds client certificate private keys as cleartext. Do not share it or attach it to a report.",
                );
            }
            if !quiet {
                crate::feedback::toast(
                    crate::feedback::Level::Success,
                    format!("Project saved to {target}"),
                );
            }
            // #1694: a JSON project past its size limit can no longer be
            // saved; say so while there is still room to act.
            let path = std::path::Path::new(target);
            if !webprobe_core::project::db::is_db_path(path)
                && let Ok(meta) = std::fs::metadata(path)
            {
                static WARNED_AT: std::sync::atomic::AtomicU64 =
                    std::sync::atomic::AtomicU64::new(0);
                let last = WARNED_AT.load(Ordering::Relaxed);
                let (step, warning) = size_warning(meta.len(), last);
                WARNED_AT.store(step, Ordering::Relaxed);
                if let Some(text) = warning {
                    crate::feedback::toast(crate::feedback::Level::Warn, text);
                }
            }
        }
        Err(e) => {
            app.proj.status = format!("save failed: {e}");
            crate::feedback::toast(crate::feedback::Level::Error, format!("Save failed: {e}"));
        }
    }
}

/// The warning for a JSON project file of `len` bytes, and the step now
/// reached. Steps are twentieths of the size limit from three quarters up;
/// the warning is given once per step (`last` is the step warned at before),
/// so a project that stays the same size is not nagged every autosave, and a
/// project that shrank below three quarters starts over.
fn size_warning(len: u64, last: u64) -> (u64, Option<String>) {
    let max = webprobe_core::project::MAX_PROJECT_FILE_BYTES;
    let step = (len.saturating_mul(20) / max).min(20);
    if step < 15 {
        return (0, None);
    }
    if step <= last {
        return (last, None);
    }
    (
        step,
        Some(format!(
            "This project file is {} of the {} a JSON project can hold. Past that it cannot be saved. Save it under a name ending in .wpdb (Project > Project file): a database project has no limit.",
            crate::feedback::byte_size(len as usize),
            crate::feedback::byte_size(max as usize),
        )),
    )
}

pub fn drain_save_results(app: &mut App) {
    let done = std::mem::take(&mut *save_results().lock());
    for (target, quiet, keys_written, result) in done {
        report_save_result(app, &target, quiet, keys_written, &result);
    }
}

/// The recorded messages of a snapshot, as handles: turning a long history
/// into project rows takes longer than a frame.
pub(crate) struct Recorded {
    history: webprobe_core::history::Shot,
    interim: Vec<(u64, webprobe_core::body::Body)>,
    crawl_items: webprobe_core::history::Shot,
    websockets: Vec<net::WsRow>,
    ws_services: std::collections::HashMap<u64, (bool, u16)>,
    ws_listeners: std::collections::BTreeMap<u64, u16>,
    ws_annotations: Vec<project::ProjectWsAnnotation>,
    issues: std::sync::Arc<Vec<crate::scan::ScanIssue>>,
    organizer: Vec<crate::organizer::OrganizerItem>,
    /// Each Repeater tab's response and < > history, in tab order.
    repeater: Vec<RepeaterMessages>,
    /// Issue #508: the attack's rows so far (a finished run stays until the
    /// next one), so they come back with the project: of the active Intruder
    /// tab, of the others, and of the saved attacks.
    intruder: Option<AttackRun>,
    intruder_tabs: Vec<Option<AttackRun>>,
    intruder_attacks: Vec<AttackRun>,
}

type RepeaterMessages = (
    Option<net::TabResponse>,
    Vec<std::sync::Arc<net::RepHistoryEntry>>,
);
type AttackRun = std::sync::Arc<webprobe_core::intruder_run::RunState>;

impl Recorded {
    fn of(app: &App) -> Self {
        Recorded {
            history: app.shared.history.shot(),
            interim: net::interim::all(&app.shared),
            crawl_items: app.shared.crawl.items.shot(),
            websockets: app.shared.ws.history.every_row(),
            ws_services: app.shared.ws.known_services(),
            ws_listeners: app.shared.ws.known_listeners(),
            ws_annotations: project::ProjectWsAnnotation::capture(&app.shared),
            issues: app.shared.issues.snapshot(),
            organizer: app.shared.organizer().lock().items.clone(),
            repeater: (app.shared.repeaters.lock().iter())
                .map(|r| (r.response.clone(), r.history.clone()))
                .collect(),
            intruder: app.intr.x.run.clone(),
            intruder_tabs: (app.intr.parked_views())
                .map(|(_, v)| v.x.run.clone())
                .collect(),
            intruder_attacks: (app.dash.attacks.entries.iter())
                .filter(|e| e.saved)
                .map(|e| e.run.clone())
                .collect(),
        }
    }

    pub(crate) fn put_into(self, mut data: project::ProjectData) -> project::ProjectData {
        let rows = |rows: webprobe_core::history::Shot| -> Vec<_> {
            rows.rows()
                .map(|e| project::ProjectHistory::from_row(&e))
                .collect()
        };
        let history = project::HistoryItems::of_session(self.history);
        data.interim_responses = project::ProjectInterim::of_items(&self.interim, &history);
        data.history = history;
        data.crawl_items = rows(self.crawl_items);
        data.websockets = (self.websockets.iter())
            .map(|e| project::ProjectWebsocket::from_entry(e))
            .collect();
        data.websocket_services =
            project::ws_services_of(&self.ws_services, &self.ws_listeners, &data.websockets);
        data.websocket_annotations = self.ws_annotations;
        data.issues = (self.issues.iter())
            .map(project::ProjectIssue::from_issue)
            .collect();
        data.organizer = (self.organizer.iter())
            .map(project::saved_organizer_item)
            .collect();
        for (tab, (response, history)) in data.repeaters.iter_mut().zip(self.repeater) {
            (tab.response, tab.response_b64) =
                project::ProjectRepeater::encode_response(response.as_deref());
            tab.history = (history.iter())
                .map(|e| project_repeater_history_of(e))
                .collect();
        }
        let results = |run: Option<AttackRun>| run.as_deref().map(project_results_of);
        data.intruder.results = results(self.intruder).unwrap_or_default();
        for (tab, run) in data.intruder_tabs.iter_mut().zip(self.intruder_tabs) {
            tab.results = results(run).unwrap_or_default();
        }
        for (attack, run) in data.intruder_attacks.iter_mut().zip(self.intruder_attacks) {
            attack.attack.results = project_results_of(&run);
        }
        data
    }
}

/// Issue #508: an entry of a tab's < > history, like Burp keeps it, with its
/// own body bytes (AR-09): two entries can read the same lossy text and hold
/// different bodies, so a lookup by text can store another entry's body.
fn project_repeater_history_of(e: &net::RepHistoryEntry) -> project::ProjectRepeaterHistory {
    let (response, response_b64) = project::ProjectRepeater::encode_response(e.response.as_deref());
    project::ProjectRepeaterHistory {
        request: e.request.clone(),
        response,
        response_b64,
        status: e.status.clone(),
        request_body_b64: (e.request_body.as_ref())
            .map(|b| webprobe_core::util::b64_encode(b))
            // An entry without its own bytes (an older file, or a text body)
            // falls back to the remembered lookup.
            .or_else(|| project::ProjectRepeater::encode_request_body(&e.request)),
    }
}

/// The whole project as data, in memory (bodies are shared handles): what a
/// save writes and what Settings works on.
pub fn project_snapshot(app: &mut App) -> project::ProjectData {
    // AR-05: live passive audits run on their own thread. Give the queued
    // ones a moment, so a save right after the last response holds its
    // issues; bounded, because this runs on the UI thread. The autosave does
    // not wait: the next one holds them.
    net::live_audit(&app.shared).wait_idle(std::time::Duration::from_millis(300));
    let (data, recorded) = project_parts(app);
    recorded.put_into(data)
}

/// [`project_snapshot`] with the recorded messages still apart: what the
/// autosave does on the UI thread.
pub(crate) fn project_parts(app: &mut App) -> (project::ProjectData, Recorded) {
    let recorded = Recorded::of(app);
    (project_tools(app), recorded)
}

/// The project without the recorded messages: settings, and what the tools
/// hold.
pub(crate) fn project_tools(app: &mut App) -> project::ProjectData {
    // One Organizer lock for both fields below: two lock() temporaries in a
    // single struct expression keep the first guard alive until the end of
    // the statement, so the second lock deadlocks the same thread.
    let organizer_slot = app.shared.organizer();
    let org = organizer_slot.lock();
    // Each shared lock is taken and released in its own statement: in one
    // struct literal every guard would live to the end of the statement, so
    // a second lock of the same mutex deadlocked (scan_config, every save
    // hung) and holding ~17 locks at once risked lock-order deadlocks with
    // engine threads (issues -> tasks here, tasks -> issues in the runner).
    let locked_match_request = app
        .shared
        .mr
        .request
        .lock()
        .iter()
        .map(|r| project::ProjectRule::from_rule("request", r))
        .collect();
    let locked_match_response = app
        .shared
        .mr
        .response
        .lock()
        .iter()
        .map(|r| project::ProjectRule::from_rule("response", r))
        .collect();
    // One look at one state of the scope: both lists and the mode.
    let (locked_scope, locked_scope_advanced_mode, locked_scope_advanced) = {
        let scope = app.shared.scope.lock();
        (
            scope
                .iter()
                .map(|s| project::ProjectScope {
                    enabled: s.enabled,
                    include: s.include,
                    pattern: s.pattern.clone(),
                    is_regex: s.is_regex,
                })
                .collect(),
            scope.advanced_mode(),
            scope
                .advanced_rules()
                .iter()
                .map(project::ProjectAdvancedScope::from_rule)
                .collect(),
        )
    };
    let locked_cookie_jar = Some(project::ProjectCookieJar::from_jar(
        &app.shared.session.cookie_jar.lock(),
    ));
    let repeater_options =
        crate::repeater_tab_options::saved(&crate::repeater_tab_options::common(app));
    let locked_intercept_rules = Some(app.shared.intercept.rules.lock().rules().to_vec());
    let locked_session_rules = app
        .shared
        .session
        .rules
        .lock()
        .iter()
        .map(project::ProjectSessionRule::of)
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
    #[cfg(feature = "agent")]
    let mut made = webprobe_core::agent_access::made_tabs(&app.shared);
    // The mark of a tab outlives a save by a build without agents.
    #[cfg(not(feature = "agent"))]
    let mut made: std::collections::BTreeMap<u64, String> = net::made_tabs::all(&app.shared)
        .into_iter()
        .map(|(id, maker)| (id, maker.name))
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
            response: None,
            response_b64: None,
            request_body_b64: app
                .repeater
                .body_of(r.id, &r.request)
                .map(|b| webprobe_core::util::b64_encode(&b)),
            result_line: r.result_line.clone(),
            history: Default::default(),
            sni: app.repeater.sni.get(&r.id).cloned(),
            options: (app.rops.tab_options.get(&r.id)).map(crate::repeater_tab_options::saved),
            made_by: made.remove(&r.id),
            text_tags: webprobe_core::conversion_tags::traffic::saved(&app.shared, r.id),
            // #1131: a WebSocket tab's target and upgrade request.
            ws: r
                .ws
                .and_then(|id| webprobe_core::ws_repeater::session_by_id(&app.shared, id))
                .map(|s| project::ProjectWsTab {
                    host: s.host.clone(),
                    port: s.port,
                    tls: s.tls,
                    handshake: s.handshake.lock().clone(),
                }),
        })
        .collect();
    // R-12: the Repeater groups, members as positions in the saved tab list.
    let locked_rep_groups = {
        let order: Vec<u64> = app.shared.repeaters.lock().iter().map(|r| r.id).collect();
        webprobe_core::send_group::to_project(&app.repeater.groups.groups, &order)
    };
    let locked_upstream = app.shared.egress.upstream.lock().clone();
    let locked_upstream_rules = app.shared.egress.rules.lock().clone();
    let locked_site_links = app.shared.crawl.links.lock().iter().cloned().collect();
    let locked_site_forms = app.shared.crawl.forms.lock().iter().cloned().collect();
    // AR-03: one settings snapshot for the scanner, HTTP and live-audit
    // sections (was: a shared_config clone plus per-field atomic reads,
    // with HTTP options locked a second time below).
    let settings = webprobe_core::scan_config::settings_snapshot(&app.shared);
    let mut locked_scanner = project::ProjectScanner {
        speed: settings.speed,
        accuracy: settings.accuracy,
        extra_checks: settings.extra_checks,
        concurrency: Some(settings.concurrency).filter(|n| *n != net::DEFAULT_SCAN_CONCURRENCY),
        resource_pool: Some(webprobe_core::resource_pool::pool_state(&app.shared).options())
            .filter(|p| *p != Default::default()),
        ..Default::default()
    };
    settings.scan.save_into(&mut locked_scanner);
    locked_scanner.library = crate::scan_library_ui::project_entries(app);
    locked_scanner.library_selection = app.dash.scan_lib.launch.clone();
    let embed_client_keys = app.shared.egress.embed_client_keys.load(Ordering::SeqCst);
    let locked_proxy = project::ProjectProxy {
        listeners: settings
            .listeners
            .into_iter()
            .map(|l| project::ProjectListener {
                bind: l.bind,
                port: l.port,
                http2: l.http2,
                running: l.enabled,
            })
            .collect(),
        listener_off: app.shared.listen.off.load(Ordering::SeqCst),
        listener_all_interfaces: app.shared.listen.all_interfaces.load(Ordering::SeqCst),
        ws_intercept_client: app.shared.ws.intercept_client.load(Ordering::SeqCst),
        ws_intercept_server: app.shared.ws.intercept_server.load(Ordering::SeqCst),
        redirects: {
            let mut v: Vec<(u16, String, u16)> = app
                .shared
                .listen
                .redirects
                .lock()
                .iter()
                .map(|(lp, to)| {
                    let host = to.host.clone().unwrap_or_default();
                    (*lp, host, to.port.unwrap_or_default())
                })
                .collect();
            v.sort();
            v
        },
        redirects_over_tls: {
            let redirects = app.shared.listen.redirects.lock();
            let forced = redirects.iter().filter(|(_, to)| to.force_tls);
            let mut ports: Vec<u16> = forced.map(|(port, _)| *port).collect();
            ports.sort_unstable();
            ports
        },
        listener_tls: net::listeners_tls(&app.shared),
        response_rules: Some(app.shared.intercept.response_rules.lock().rules()),
        tls_pass_through: app.shared.egress.tls_bypass.lock().clone(),
        client_certificates: app
            .shared
            .egress
            .client_certs
            .lock()
            .iter()
            .map(|r| {
                // #698 b: a key re-read from a path the project named is
                // never re-embedded; the saved entry keeps the path and
                // the key loads again on the machine that has the file.
                // Fail closed: only material from outside a project file
                // is embedded. #690: a keychain-backed rule writes the
                // reference, never the secret, opt-in or not.
                let embed =
                    embed_client_keys && !r.key_from_project_path && r.key_keychain.is_empty();
                project::ProjectClientCertificate {
                    host: r.host_pattern.clone(),
                    // A certificate file may carry the key too: without the
                    // opt-in the saved text has no private key block, and the
                    // path brings the key back.
                    certificate_pem: if embed {
                        r.cert_pem.clone()
                    } else {
                        project::strip_private_keys(&r.cert_pem)
                    },
                    // The key is saved only when the project opts in (#571).
                    key_pem: if embed {
                        r.key_pem.clone()
                    } else {
                        String::new()
                    },
                    cert_path: r.cert_path.clone(),
                    key_path: r.key_path.clone(),
                    key_keychain: r.key_keychain.clone(),
                }
            })
            .collect(),
        embed_client_keys,
        streaming_responses: app.shared.streaming().lock().clone(),
        listener_http2: app.shared.listen.http2.load(Ordering::SeqCst),
        http2_enabled: settings.http2,
        http1_keep_alive: settings.keep_alive,
        http3: app.shared.conn.http3.load(Ordering::SeqCst),
        ws_match_replace_rules: app.shared.ws.rules.lock().rules().to_vec(),
        ws_match_replace_disable_out_of_scope: app
            .shared
            .ws
            .rules_in_scope_only
            .load(Ordering::SeqCst),
        ws_intercept_in_scope_only: app.shared.ws.intercept_in_scope.load(Ordering::SeqCst),
        match_replace_disable_out_of_scope: crate::net::mr_in_scope_only(&app.shared),
        strip_sec_websocket_extensions: app.shared.ws.strip_extensions.load(Ordering::SeqCst),
        response_modification: crate::net::response_modification(&app.shared),
        incoming_request_edits: crate::net::incoming_request_edits(&app.shared),
        redirections: crate::net::redirections(&app.shared),
    };
    let locked_tasks = project::ProjectTasks {
        live_passive_crawl: app.shared.crawl.capture.load(Ordering::SeqCst),
        live_audit: settings.live_audit_enabled,
        scans: project::ProjectScanTask::save_all(&app.shared),
        live_tasks: crate::net::live_tasks(&app.shared).save_list(),
    };
    // Copy Collaborator settings out and drop the lock before the project
    // value is built. The background pump locks the same state to mint
    // payloads, and this snapshot must not hold it across the rest.
    let (collab_server, collab_poll, collab_retention) = {
        let collab = app.collab_state.lock();
        (
            collab.remote_choice.clone(),
            collab.poll_secs(),
            collab.retention_secs(),
        )
    };
    // The sessions with ids still waiting; the current one then stays at the
    // server when it is dropped.
    let callbacks = project::callbacks::capture(&app.shared);
    {
        let collab = app.collab_state.lock();
        if let Some(current) = collab.saved_session() {
            collab.keep_session(
                callbacks
                    .iter()
                    .any(|k| k.correlation_id == current.correlation_id),
            );
        }
    }
    // Read in one go: the lock must not still be held where another field of
    // the document below takes it.
    let (logger_rows, logging_on, capture, rules) = {
        let mut log = app.log.store.lock();
        let items = log.items(&app.shared.history);
        let rows = log
            .logger
            .rows(.., &items)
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
                source: e.source.clone(),
                hist_id: e.hist_id,
                item_uuid: e.item_uuid.clone(),
                task: e.task,
                param_count: e.param_count,
                timing: (e.timing).map(|t| (t.sent_ms, t.start_nanos, t.end_nanos)),
            })
            .collect();
        let capture = &log.logger.capture;
        (
            rows,
            log.on,
            (!capture.is_default()).then(|| capture.clone()),
            (*log.rules).clone(),
        )
    };
    project::ProjectData {
        version: project::PROJECT_VERSION,
        version_floor: project::PROJECT_VERSION_FLOOR,
        saved_at: crate::util::now_secs(),
        project_id: webprobe_core::ext_calls::project_id(&app.shared),
        match_request: locked_match_request,
        match_response: locked_match_response,
        scope: locked_scope,
        scope_advanced_mode: locked_scope_advanced_mode,
        scope_advanced: locked_scope_advanced,
        out_of_scope_requests: project::ProjectOutOfScope::from_setting(
            &webprobe_core::net::out_of_scope_requests(&app.shared),
        ),
        connection_timeouts: {
            let t = webprobe_core::dns::project_timeouts();
            (t != webprobe_core::dns::Timeouts::default()).then_some(t)
        },
        hostname_resolution: webprobe_core::dns::hostname_overrides(),
        platform_authentication: {
            let auth = webprobe_core::net::platform_auth::settings(&app.shared);
            (auth != Default::default()).then_some(auth)
        },
        tls_negotiation: {
            let n = webprobe_core::net::tls_negotiation(&app.shared);
            (!n.is_default()).then_some(n)
        },
        network: {
            let n = webprobe_core::net::network_options(&app.shared);
            (!n.is_default()).then_some(n)
        },
        traffic_logging: {
            let logging = webprobe_core::traffic_log::settings(&app.shared);
            (!logging.is_empty()).then_some(logging)
        },
        cookie_jar: locked_cookie_jar,
        intercept_rules: locked_intercept_rules,
        session_rules: locked_session_rules,
        macros: locked_macros,
        repeaters: locked_repeaters,
        repeater_groups: locked_rep_groups,
        audit_log: project::ProjectAuditLogEntry::capture(&app.shared),
        upstream: locked_upstream,
        upstream_rules: locked_upstream_rules,
        listener_port: app.shared.listen.proxy_port.load(Ordering::SeqCst),
        appearance: {
            let (_, density, font_scale) = crate::theme::appearance();
            project::Appearance {
                palette: crate::theme::chosen_palette().label().into(),
                follow_system: crate::theme::follows_system(),
                density: density.label().into(),
                font_scale,
            }
        },
        logger: logger_rows,
        organizer_collections: org
            .collections
            .iter()
            .map(|c| project::ProjectOrganizerCollection {
                id: c.id,
                name: c.name.clone(),
                description: c.description.clone(),
            })
            .collect(),
        intruder: project_intruder_of(&app.intr, &app.intr.tab_names()[app.intr.active_tab()]),
        // #663: the other Intruder tabs, in order around the active one.
        intruder_tabs: app
            .intr
            .parked_views()
            .map(|(i, v)| project_intruder_of(v, &app.intr.tab_names()[i]))
            .collect(),
        intruder_active: (app.intr.tab_names().len() > 1).then(|| app.intr.active_tab()),
        // #1253: the attacks of the history saved to the project file, and
        // what closing a results window does.
        intruder_attacks: app
            .dash
            .attacks
            .entries
            .iter()
            .filter(|e| e.saved)
            .map(project_attack_of)
            .collect(),
        intruder_close: Some(app.dash.attacks.close.to_project()),
        decoder: {
            // #958: stages are bytes; text in the file, plus the exact bytes
            // where the text cannot hold them.
            let (input, input_b64) = project::ProjectDecoder::encode(&app.decoder.input);
            let (output, output_b64) = project::ProjectDecoder::encode(&app.decoder.output);
            project::ProjectDecoder {
                input: input.clone(),
                output,
                input_b64,
                output_b64,
                // Issue #508: the stages below the input, each with the text
                // it was made from.
                steps: {
                    let mut prev = input;
                    app.decoder
                        .chain
                        .iter()
                        .map(|stage| {
                            let (text, output_b64) = project::ProjectDecoder::encode(&stage.bytes);
                            let step = project::ProjectDecoderStep {
                                input: std::mem::take(&mut prev),
                                output: text.clone(),
                                hex: stage.hex,
                                output_b64,
                                // The operation, and the name of its stored
                                // key when it has one; never a key.
                                op: stage
                                    .step
                                    .as_ref()
                                    .map(webprobe_core::steps::Step::saved_op),
                                part: stage.part,
                            };
                            prev = text;
                            step
                        })
                        .collect()
                },
            }
        },
        site_links: locked_site_links,
        site_forms: locked_site_forms,
        crawled_pages: (webprobe_core::crawled_pages::all(&app.shared).iter())
            .map(|page| (**page).clone())
            .collect(),
        scanner: locked_scanner,
        extension_data: webprobe_core::ext_host::with_host(&app.shared, |h| h.data_to_save()),
        proxy: locked_proxy,
        tasks: locked_tasks,
        layout: project::ProjectLayout {
            tab: tab_name(app.tab).into(),
            proxy_sub: Some(app.hist.proxy_sub),
            target_sub: Some(app.target.sub),
            target_view: Some(app.target.view),
            intruder_sub: Some(app.intr.sub),
            sequencer_sub: Some(app.sequencer.sub),
            // The stored value keeps the old numbering: 0 crawl, 1 audit,
            // 2 for the direct scan and any queued task's card (the layout
            // restore has never persisted a task selection).
            dashboard_task: Some(match app.dash.task {
                crate::dash_view::DashCard::Crawl => 0,
                crate::dash_view::DashCard::Audit => 1,
                _ => 2,
            }),
            dock: Some(app.detail.dock_sel),
            split_detail: Some(app.detail.split),
            rep_split: Some(app.repeater.split),
            rep_arrangement: Some(app.repeater.arrangement.id().to_string()),
            map_split: Some(app.target.map_split),
            api_split: app.rops.api.response_share,
            site_map_tabs: Some(app.target.site_tabs),
            repeater_tab: Some(app.repeater.sel),
        },
        editors: project::ProjectEditors {
            intruder_target: app.intr.target.clone(),
            comparer_items: app.comparer.items.clone(),
            comparer_raws: app.comparer.saved_raws(),
            comparer_sent: app.comparer.saved_sent(),
            macro_name: app.shell.macro_ed.name.clone(),
            macro_request: app.shell.macro_ed.request.clone(),
            sequencer_manual: app.sequencer.manual.clone(),
        },
        // Target rows are derived from history + crawl items. Collaborator
        // interactions belong to the server session; its settings are kept.
        collaborator: project::ProjectCollaborator {
            server: Some(collab_server),
            poll_secs: Some(collab_poll),
            retention_secs: Some(collab_retention),
            callbacks,
            ..Default::default()
        },
        // Issue #508: Repeater's send options survive a restart.
        repeater_options: Some(repeater_options),
        // Issue #508: the display filters and the Organizer / Comparer view.
        // The Organizer status menu stays in egui's memory (issue #271).
        history_filter: history_filter_to_project(&app.hist.filter),
        logger_filter: project::ProjectLoggerFilter {
            text: app.log.filter.text.clone(),
            tool: app.log.filter.tool.clone(),
            status_class: app.log.filter.status_class,
            mime: app.log.filter.mime.clone(),
            by_method: app.log.filter.methods,
            ticks: app.log.filter.ticks,
            logging_on,
            capture,
            rules,
        },
        site_filter: project::ProjectSiteFilter {
            text: app.target.site_filter.text.clone(),
            in_scope_only: app.target.site_filter.in_scope_only,
            hide_unrequested: app.target.site_filter.hide_unrequested,
            rules: app.target.site_filter.rules.clone(),
        },
        organizer_view: project::ProjectOrganizerView {
            collection: app.org.coll,
            selected: app.org.sel,
            search: app.org.search.clone(),
            tab: app.org.tab,
            by_method: app.org.by_method,
        },
        comparer_view: project::ProjectComparerView {
            sel1: app.comparer.sel1,
            sel2: app.comparer.sel2,
            sync: app.comparer.sync,
            unit: app.comparer.unit_label.to_string(),
            hex: app.comparer.hex,
            bytes: app.comparer.window.is_some_and(|(_, _, bytes)| bytes),
            window_open: app.comparer.window.is_some() && !app.comparer.is_masked(),
            inline: app.comparer.inline,
        },
        sequencer: project::ProjectSequencer {
            requests: app
                .sequencer
                .requests
                .iter()
                .map(project::ProjectHistory::from_entry)
                .collect(),
            selected: app.sequencer.req_sel,
            location: app.sequencer.loc,
            selector: app.sequencer.selector.clone(),
            field: app.sequencer.field.clone(),
            custom: app.sequencer.custom.regex.clone(),
            custom_rule: serde_json::to_value(&app.sequencer.custom).ok(),
            keep_abnormal_length: !app.sequencer.ignore_abnormal,
        },
        tool_settings: webprobe_core::tool_settings::get(&app.shared),
        ca_fingerprint: Some(app.shared.mitm.ca_fingerprint()),
        api_client: webprobe_core::api_client::ProjectApiClient {
            drafts: app.rops.api.drafts(),
            ..(*webprobe_core::api_client::current(&app.shared)).clone()
        },
        burp_origin: webprobe_core::burp_project::origin(&app.shared),
        kept: project::kept::of(&app.shared).to_vec(),
        held_back: app.proj.held_back.clone(),
        jwt_keys: (*webprobe_core::jwt_keys::current(&app.shared)).clone(),
        sensitive: (*webprobe_core::sensitive::current(&app.shared)).clone(),
        authz: (*webprobe_core::authz::current(&app.shared)).clone(),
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
    // A background save is the autosave: while the file at the project path
    // failed to load, its bytes stay as they are and no queued snapshot
    // replaces them. Explicit saves (Save, Save copy, the save behind a
    // project switch) are foreground writes and still land, as does the
    // user choosing Save after a failed load.
    if background && app.proj.load_failed {
        return Ok(());
    }
    // Another WebProbe has the project open: said when it was opened, not at
    // every autosave.
    if background && project::hold::is_refused(std::path::Path::new(&app.proj.path)) {
        return Ok(());
    }
    // The restore at start is still reading the file at the project path:
    // the session is not that project yet, so nothing is written over it.
    if app.proj.restoring_at_start() {
        return if background {
            Ok(())
        } else {
            Err(format!("{} is still being opened", app.proj.path))
        };
    }
    // J-02: while the crash-recovery prompt is open, autosave (and the save
    // on exit) must not overwrite the project the user may want back; the
    // new session goes to a per-process temporary file instead.
    let target = if quiet && app.eng.suppress_autosave {
        temporary_project_path(&std::env::temp_dir(), std::process::id(), 0)
            .display()
            .to_string()
    } else {
        app.proj.path.clone()
    };
    // Before the log is told that a save begins.
    if let Err(e) = project::hold::check_save(std::path::Path::new(&target)) {
        let text = e.to_string();
        report_save_result(app, &target, quiet, false, &Err(e));
        return Err(text);
    }
    let mark = project::recovery_log::mark(&app.shared, std::path::Path::new(&target));
    let written = mark.as_ref().map(project::recovery_log::Mark::written);
    let wait_for_log = move || {
        if let Some(written) = written {
            written.wait();
        }
    };
    let logged = {
        let shared = app.shared.clone();
        let file = std::path::PathBuf::from(&target);
        let id = webprobe_core::ext_calls::project_id(&shared);
        move |result: &Result<(), project::ProjectError>| {
            if result.is_ok() {
                webprobe_core::project_files::trust::note(&file, &id);
            }
            match (result, mark) {
                (Ok(()), Some(mark)) => mark.saved(),
                (Ok(()), None) => project::recovery_log::saved_unlogged(&shared, &file, &id),
                (Err(_), _) => {}
            }
        }
    };
    if background {
        let (data, recorded) = project_parts(app);
        let keys_written = project::snapshot_holds_client_keys(&data);
        let reported = target.clone();
        project::save_made_in_background(
            std::path::PathBuf::from(&target),
            Box::new(move || {
                wait_for_log();
                recorded.put_into(data)
            }),
            Box::new(move |result| {
                logged(&result);
                save_results()
                    .lock()
                    .push((reported, quiet, keys_written, result))
            }),
        );
        return Ok(());
    }
    let data = project_snapshot(app);
    let keys_written = project::snapshot_holds_client_keys(&data);
    // Older queued snapshots land first, then this save writes inline. The
    // UI already blocked in wait_for_saves until the write finished, so the
    // blocking window is unchanged; only the thread the write runs on moves.
    project::wait_for_saves();
    wait_for_log();
    let path = std::path::PathBuf::from(&target);
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| project::save(&path, &data)))
            .unwrap_or_else(|_| Err(project::ProjectError::SavePanicked { path: path.clone() }));
    logged(&result);
    report_save_result(app, &target, quiet, keys_written, &result);
    result.map_err(|e| e.to_string())
}

/// End the work the outgoing session started: the Intruder attack (its
/// results go with it), Sequencer's live capture, a content discovery
/// session, Repeater sends, WebSocket Repeater connections, a site map
/// comparison and its scans (AR-06).
fn stop_session_work(app: &mut App) {
    crate::intruder_ui::stop(app);
    app.intr.x.run = None;
    app.intr.win = Default::default();
    // #1253: the attack history goes with the session.
    app.dash.attacks.clear();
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
    app.shared.rep.cancel_all();
    crate::repeater_groups::cancel(app);
    // #1131: and dropped, so no session or reader outlives its tab.
    webprobe_core::ws_repeater::forget_all(&app.shared);
    app.eng.compare.stop();
    // Scan tasks still open are dropped in favour of the project's, and a
    // scan in flight is told to stop and given a moment to. #1482: what a
    // task still finds after the switch, even past the wait, is dropped
    // instead of landing in the new project's issues, site map or Logger.
    if !crate::tasks::fence_for_project_switch(&app.shared, SCAN_STOP_WAIT) {
        app.shared
            .log("Project switch: a scan was still stopping when the project was replaced");
    }
}

/// What the outgoing session left in tools: it belongs to that project's
/// traffic and must not show up in the next. What the project file does
/// hold (Sequencer's requests and token location) is restored afterwards.
/// Tool settings (capture limit, the assistant's endpoint) stay.
pub(crate) fn clear_session_tools(app: &mut App) {
    // Sequencer: the requests sent to it, the captured tokens, the analysis.
    let seq = &mut app.sequencer;
    seq.requests.clear();
    seq.req_sel = None;
    seq.live_buf = None;
    seq.samples.clear();
    seq.captured.clear();
    seq.samples_live = false;
    seq.stats = None;
    seq.report = None;
    seq.bits = None;
    seq.status.clear();
    seq.field.clear();
    seq.custom = crate::extract_form::ExtractForm::of_regex("");
    // The assistant: the conversation and a prompt built from a message.
    app.ai.messages.lock().clear();
    app.ai.input.clear();
    // What the live passive audit remembers across responses is per
    // project: the forms seen (password tracking) and the scripts analysed.
    app.shared.passive().clear();
    // Applied Bambda filters and columns are verdicts on the old rows.
    app.bambdas.tables.reset_all();
    // #2102: what was copied is of that project's messages.
    app.shell.clipboard.clear();
    // Search results point into the old history.
    app.search.project_changed();
    // A site map comparison is of the old site map: stopped, then gone.
    app.eng.compare.stop();
    app.eng.compare = Default::default();
    // #2149: a simulated testing run is of the old project's requests and
    // scope. Dropping its window stops it.
    app.eng.simulate = Default::default();
}

/// How long a project switch waits for a running scan to stop. The window
/// is frozen meanwhile, so this is short; a scan stuck in a slow request
/// is left to end on its own.
const SCAN_STOP_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// Put loaded project data into the running app. With `content` false
/// (Settings > Restore defaults, settings import) only settings change:
/// history, issues, Repeater tabs, scan tasks and editors are left as they
/// are, so traffic that arrived meanwhile is never rolled back.
/// #940: a session that starts without a project file to restore, and with
/// no rules from elsewhere, starts with the disabled preset rules, as a new
/// project does.
pub fn install_preset_rules(app: &App) {
    // Rules that came from elsewhere (a config file, a test hook) win.
    if !app.shared.mr.request.lock().is_empty() || !app.shared.mr.response.lock().is_empty() {
        return;
    }
    let (request, response) = project::preset_match_rules();
    let compile = |list: &[project::ProjectRule]| {
        std::sync::Arc::new(webprobe_core::rules::CompiledMrRules::new(
            list.iter().map(project::ProjectRule::to_rule).collect(),
        ))
    };
    *app.shared.mr.request.lock() = compile(&request);
    *app.shared.mr.response.lock() = compile(&response);
}

pub fn apply_project(app: &mut App, data: &project::ProjectData, content: bool) {
    apply_project_with(app, data, content, None);
}

/// The history items of a project as the session holds them, with the
/// derived columns worked out: the slow part of putting a large project
/// in, and one that needs nothing of the running session, so the restore
/// at start does it on the thread that read the file.
pub(crate) fn history_entries(data: &project::ProjectData) -> Prepared {
    project::prepare_history(data)
}

/// [`apply_project`], with `data`'s history items already converted
/// ([`history_entries`]) when the caller did that off the UI thread.
pub(crate) fn apply_project_with(
    app: &mut App,
    data: &project::ProjectData,
    content: bool,
    history: Option<Prepared>,
) {
    // A scope that arrives with a project or a settings file is not the
    // user's first entry.
    app.shell.scope_had_entry = None;
    // Another project's messages must not stay held for this one, and what
    // it was running must not keep sending into this one.
    if content {
        net::intercept_release_all(&app.shared, false);
        stop_session_work(app);
        // What was deleted from the outgoing project does not come back into
        // this one.
        app.shell.toasts.drop_actions();
    }
    if content {
        // The log is the outgoing session's; `keep_recovery_log` starts one
        // for this project.
        project::recovery_log::stop(&app.shared);
        app.proj.path_draft = None;
        app.proj.restored = project::recovery_log::Known::of(data);
        if let Some(text) = project::recovery_log::notice(data) {
            app.shared.log(&text);
            crate::feedback::toast(crate::feedback::Level::Info, text);
        }
        app.shared
            .history
            .replace_with(history.unwrap_or_else(|| history_entries(data)));
        project::ProjectInterim::restore(&app.shared, &data.interim_responses);
        // #1329 r3, #1479: the crawl's record, queue, counters and log are
        // the replaced project's; the opened project starts its own.
        app.shared.crawl.reset_for_project();
        // #642: the opened project's own id (an older file: its path's id,
        // written by the next save). A new project sets its own afterwards.
        webprobe_core::ext_calls::open_project_identity(
            &app.shared,
            &app.proj.path,
            Some(&data.project_id),
        );
    }
    // Everything the engine itself acts on (also what a headless run
    // restores from a project). That replaces the client-certificate list
    // with the project file's entries; put `--config-file` rules back in
    // front so a later restore does not drop them.
    let client_cert_load = project::apply_engine_settings(&app.shared, data);
    install_config_client_certs(app);
    // #698 g: a project written by a newer build says so on load; saving
    // it from this build drops the fields the newer build added.
    if let Some(warning) = project::version_floor_warning(data) {
        app.shared.log(&warning);
        crate::feedback::toast(crate::feedback::Level::Warn, warning);
    }
    // Issue #571: a project from before keys stayed out of the file may hold
    // cleartext keys, and a moved key file leaves a certificate without one.
    // The notes come from the one read of the key files above (#698 i),
    // about the rules in effect after the config-file ones went in front
    // (#886 item 6).
    let notes = {
        let rules = app.shared.egress.client_certs.lock();
        project::notes_for_effective_client_certs(&client_cert_load, &rules)
    };
    for note in notes {
        app.shared.log(&note);
        crate::feedback::toast(crate::feedback::Level::Warn, note);
    }
    // Older files saved no scope: their rules come back as header rules
    // (issue #508). Say so, so the user knows to set the scope again.
    let legacy_rules = data
        .match_request
        .iter()
        .chain(&data.match_response)
        .filter(|r| r.scope.is_empty())
        .count();
    if legacy_rules > 0 {
        app.shared.log(&webprobe_core::util::plurals(format!(
            "{legacy_rules} match and replace rule(s) from an older project were restored as header rules; set their scope again"
        )));
    }
    *app.shared.intercept.rules.lock() = crate::intercept_rules::CompiledInterceptRules::new(
        data.intercept_rules
            .clone()
            .unwrap_or_else(crate::intercept_rules::defaults),
    );
    if content {
        // AR-09: a captured binary body is sent as captured again, and each
        // tab keeps its own (two tabs can share one lossy text).
        let mut bodies = std::collections::HashMap::new();
        // #972: each tab's "Override SNI" under its fresh id.
        let mut sni = std::collections::HashMap::new();
        let mut tab_options = std::collections::HashMap::new();
        let idle_ms = app.shared.streaming().lock().repeater_idle_ms;
        *app.shared.repeaters.lock() = data
            .repeaters
            .iter()
            .map(|r| {
                let id = app.shared.rep.new_tab_id();
                // AR-09: the history entries first, so the live request's
                // own registration wins the remembered-by-text lookups.
                for h in &r.history {
                    h.restore_request_body();
                }
                r.restore_request_body();
                if let Some(body) = webprobe_core::util::binary_body_of(r.request.as_bytes()) {
                    bodies.insert(id, body);
                }
                // #972 review: a saved name that is not a valid server
                // name is dropped and said, not sent as the host instead.
                match r.sni.as_deref().map(str::trim) {
                    Some(name) if net::sni_name_ok(name) || name == net::NO_SERVER_NAME => {
                        sni.insert(id, name.to_string());
                    }
                    Some(name) => app.shared.log(&format!(
                        "Repeater tab \"{}\": the saved Override SNI {name:?} is not a valid server name and was dropped",
                        r.name
                    )),
                    None => {}
                }
                if let Some(own) = &r.options {
                    tab_options.insert(id, crate::repeater_tab_options::restored(own, idle_ms));
                }
                (id, r)
            })
            .inspect(|(id, r)| {
                net::made_tabs::restore(&app.shared, *id, r.made_by.as_deref());
                webprobe_core::conversion_tags::traffic::restore(&app.shared, *id, &r.text_tags);
            })
            .map(|(id, r)| net::RepTab {
                id,
                name: r.name.clone(),
                host: r.host.clone(),
                port: r.port,
                https: r.https,
                request: r.request.clone(),
                response: r.response_bytes().map(Into::into),
                result_line: r.result_line.clone(),
                // Issue #508: the tab's < > history comes back; the tab
                // shows the live item, and where a redirect was followed
                // from (response_sources) stays session-only. Each entry
                // keeps its own binary body bytes (AR-09), so < > and Send
                // replay that entry's captured bytes, not another entry's
                // that reads the same.
                history: r
                    .history
                    .iter()
                    .map(|h| {
                        std::sync::Arc::new(net::RepHistoryEntry {
                            request: h.request.clone(),
                            response: net::RepHistoryEntry::kept(
                                h.response_bytes().as_deref(),
                            ),
                            status: h.status.clone(),
                            request_body: h.request_body(),
                        })
                    })
                    .collect(),
                hist_pos: r.history.len(),
                response_sources: Vec::new(),
                // #1131: a WebSocket tab comes back disconnected, ready to
                // open its connection with the saved upgrade request.
                ws: r.ws.as_ref().map(|w| {
                    webprobe_core::ws_repeater::new_session(
                        &app.shared,
                        &w.host,
                        w.port,
                        w.tls,
                        &w.handshake,
                        None,
                    )
                    .id
                }),
            })
            .collect();
        net::made_tabs::fill_answers(&app.shared);
        app.repeater.bodies = bodies;
        app.repeater.sni = sni;
        app.rops.tab_options = tab_options;
        // R-12: the project's groups over the tabs' fresh ids.
        let fresh: Vec<u64> = app.shared.repeaters.lock().iter().map(|r| r.id).collect();
        app.repeater.groups.groups =
            webprobe_core::send_group::from_project(&data.repeater_groups, &fresh, || {
                app.shared.rep.new_tab_id()
            });
        // Restored tabs keep the groups the file gave them.
        app.repeater.groups.seen_tab = None;
        *app.shared.issues.lock() = data
            .issues
            .iter()
            .map(project::ProjectIssue::to_issue)
            .collect();
        webprobe_core::api_client::replace(&app.shared, data.api_client.clone());
        app.rops.api.restore(&app.shared);
        webprobe_core::burp_project::set_origin(&app.shared, data.burp_origin.clone());
        app.hist.update_burp_number_column(&app.shared);
        project::kept::replace(&app.shared, data.kept.clone());
        app.proj.held_back = data.held_back.clone();
        webprobe_core::jwt_keys::replace(&app.shared, data.jwt_keys.clone());
        webprobe_core::sensitive::replace(&app.shared, data.sensitive.clone());
        webprobe_core::sensitive::follow_new_traffic(&app.shared);
        webprobe_core::authz::replace(&app.shared, data.authz.clone());
        // Cross-response passive state belongs to the project it was built in.
        app.shared.passive().clear();
        // Montoya extensions get this project's extensionData().
        webprobe_core::ext_host::with_host(&app.shared, |h| {
            h.restore_data(data.extension_data.clone());
        });
        let renamed = app.shared.ws.replace_history_with(
            data.websockets
                .iter()
                .map(project::ProjectWebsocket::to_entry)
                .collect(),
            &project::ws_service_tuples(&data.websocket_services),
        );
        project::restore_ws_listeners(&app.shared, &renamed, &data.websocket_services);
        project::ProjectWsAnnotation::restore(&app.shared, &data.websocket_annotations);
    }
    let listen = &app.shared.listen;
    let was = (
        listen.off.swap(data.proxy.listener_off, Ordering::SeqCst),
        (listen.all_interfaces).swap(data.proxy.listener_all_interfaces, Ordering::SeqCst),
    );
    if was != (data.proxy.listener_off, data.proxy.listener_all_interfaces) {
        listen.restart.store(true, Ordering::SeqCst);
    }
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
    crate::theme::set_follow_system(data.appearance.follow_system);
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
    project::recount_ids(&app.shared);
    app.target.map_cache_len = usize::MAX;
    // Last, over everything the project just set: a `--config-file`
    // outlives every project opened in the run.
    apply_config_file_options(app);
    if content {
        // #1313: the desktop app opens every project with task execution
        // paused, as Burp 2026.11.3 does.
        webprobe_core::tasks::project_opened(&app.shared);
    }
}

/// What a settings reset must not lose (#698 c): the client-certificate
/// keys with no way back (a PKCS#12 archive whose password is never saved,
/// an entry whose file is gone or holds no key, a keychain key, #1024), and
/// which loaded keys the user picked, so re-reading them through the reset
/// does not mark them as named by a project (#886 item 5).
pub(crate) struct KeptClientKeys {
    rules: Vec<net::ClientCertRule>,
    /// Host, key source path and certificate of each user-picked key.
    user_picked: Vec<(String, String, String)>,
}

/// The file a rule's key is read from: its key file, or its certificate
/// file when the key is carried in the certificate PEM.
fn key_source(r: &net::ClientCertRule) -> &str {
    if !r.key_path.is_empty() {
        &r.key_path
    } else if r.key_pem.is_empty() && !r.keyless() {
        &r.cert_path
    } else {
        ""
    }
}

impl KeptClientKeys {
    /// How many rules are kept.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.rules.len()
    }
}

/// Take what a reset would lose; give it back after with
/// [`restore_kept_client_keys`].
pub(crate) fn keep_unrecoverable_client_keys(app: &App) -> KeptClientKeys {
    let rules = app.shared.egress.client_certs.lock();
    KeptClientKeys {
        rules: rules
            .iter()
            .filter(|r| net::ClientCertRule::key_has_no_way_back(r))
            .cloned()
            .collect(),
        user_picked: rules
            .iter()
            .filter(|r| !r.key_from_project_path && !key_source(r).is_empty())
            .map(|r| {
                (
                    r.host_pattern.clone(),
                    key_source(r).to_string(),
                    r.cert_pem.clone(),
                )
            })
            .collect(),
    }
}

/// Put back what [`keep_unrecoverable_client_keys`] took; returns how many
/// rules were put back. A rule the reset left in place (a reset of another
/// page) is not added again (#886 item 7); a keyless copy of it is replaced.
pub(crate) fn restore_kept_client_keys(app: &App, kept: KeptClientKeys) -> usize {
    let mut rules = app.shared.egress.client_certs.lock();
    for r in rules.iter_mut() {
        if r.key_from_project_path
            && kept.user_picked.iter().any(|(h, p, c)| {
                h.eq_ignore_ascii_case(&r.host_pattern) && p == key_source(r) && *c == r.cert_pem
            })
        {
            r.key_from_project_path = false;
        }
    }
    let mut n = 0;
    for rule in kept.rules {
        let same = |r: &net::ClientCertRule| {
            r.host_pattern.eq_ignore_ascii_case(&rule.host_pattern) && r.cert_pem == rule.cert_pem
        };
        // A key carried in the certificate PEM counts as a key.
        if rules.iter().any(|r| same(r) && !r.keyless()) {
            continue;
        }
        n += 1;
        if let Some(i) = rules.iter().position(same) {
            rules[i] = rule;
            continue;
        }
        // Appended, not `add_to`: that replaces a keyless rule for the
        // host whatever its certificate, and would drop a config-file
        // certificate the reset installed (#1107 review).
        rules.push(rule);
    }
    n
}

/// A settings reset that keeps the client-certificate keys with no way back
/// (#698 c) and publishes the result at once (#1112): connections wait at
/// the publish gate while `reset` installs its list and the kept rules go
/// back in, so none sees the list without them. Returns how many rules were
/// put back.
pub(crate) fn reset_keeping_client_keys(
    app: &mut App,
    reset: impl FnOnce(&mut App) -> Result<(), String>,
) -> Result<usize, String> {
    let shared = app.shared.clone();
    let _publishing = shared.egress.client_certs_publish.write();
    let kept = keep_unrecoverable_client_keys(app);
    reset(app)?;
    Ok(restore_kept_client_keys(app, kept))
}

/// A `--config-file`'s proxy message handling, its own upstream proxies
/// and its view settings (display filters, the Logger's capture filter,
/// Sequencer and Repeater options), put in force over whatever project
/// was just applied: a config file outlives every project opened in the
/// run. Applying it again changes nothing. Returns the notes of what
/// could not be read.
pub(crate) fn apply_config_file_options(app: &mut App) -> Vec<String> {
    let trees = std::mem::take(&mut app.proj.config_trees);
    let mut notes = Vec::new();
    for tree in &trees {
        webprobe_core::burp_config::apply_project_connections(tree, &app.shared, &mut notes);
        webprobe_core::burp_config::apply_network_options(tree, &app.shared, &mut notes);
        webprobe_core::burp_config::apply_proxy_message_options(tree, &app.shared, &mut notes);
        crate::tools::apply_view_options(app, tree, &mut notes);
    }
    app.proj.config_trees = trees;
    notes
}

/// `--config-file` client certificates go in front of the project's.
/// The first matching rule wins. Rules already present (a project saved
/// while they were prepended, or this function running again) are kept
/// once, in the config-file order.
pub(crate) fn install_config_client_certs(app: &App) {
    // `--config-file` TLS negotiation outlives the project's own, so a
    // project opened later cannot turn certificate verification off. It
    // was built once at startup, so it builds here.
    if let Some(n) = app.proj.config_tls_negotiation.clone()
        && let Err(e) = net::set_tls_negotiation(&app.shared, n)
    {
        app.shared
            .log(&format!("--config-file ssl.negotiation: {e}"));
    }
    let config = &app.proj.config_client_certs;
    if config.is_empty() {
        return;
    }
    // #698 l: the config file is the explicit later source; a project entry
    // with the same host and certificate is dropped for it, and the drop is
    // said out loud (host and certificate path, never key material).
    let (merged, notes) = {
        let certs = app.shared.egress.client_certs.lock();
        net::ClientCertRule::merge_config_rules(config, &certs)
    };
    *app.shared.egress.client_certs.lock() = merged;
    for note in notes {
        app.shared.log(&note);
        crate::feedback::toast(crate::feedback::Level::Warn, note);
    }
}

pub fn restore_project(app: &mut App, quiet: bool) {
    let loaded = project::open(std::path::Path::new(&app.proj.path)).map_err(|e| e.to_string());
    finish_restore(app, loaded, None, quiet, None);
}

/// The second half of [`restore_project`], for a caller that read the file
/// at `app.proj.path` itself (the restore at start reads it on a worker
/// thread, `project_start::restore_at_start`), and perhaps converted its
/// history items there too (`history`, see [`history_entries`]). `answer` is
/// the user's, when the project was asked about.
pub(crate) fn finish_restore(
    app: &mut App,
    loaded: Result<project::ProjectData, String>,
    history: Option<Prepared>,
    quiet: bool,
    answer: Option<crate::project_trust::Answer>,
) {
    match loaded {
        Ok(mut data) => {
            let path = app.proj.path.clone();
            crate::project_trust::admit(app, &path, &mut data, answer);
            apply_project_with(app, &data, true, history);
            app.proj.load_failed = false;
            app.proj.status = format!("restored {}", app.proj.path);
            if !quiet {
                crate::feedback::toast(
                    crate::feedback::Level::Success,
                    format!("Project restored from {}", app.proj.path),
                );
            }
        }
        Err(e) => {
            // The file stays as it is: an automatic save of the default
            // session must not replace a project that could not be read.
            app.proj.load_failed = true;
            app.proj.status = format!("restore failed: {e}");
        }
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
        *app.shared.crawl.forms.lock() = data.site_forms.iter().cloned().collect();
        webprobe_core::crawled_pages::replace(&app.shared, data.crawled_pages.clone());
        project::callbacks::restore(&app.shared, &data.collaborator.callbacks);
    }
    let cs = &data.collaborator;
    {
        let mut collab = app.collab_state.lock();
        if let Some(server) = cs.server.as_ref().filter(|s| !s.trim().is_empty()) {
            collab.remote_choice = server.clone();
        }
        if let Some(secs) = cs.poll_secs {
            collab.set_poll_secs(secs);
        }
        if let Some(secs) = cs.retention_secs {
            collab.set_retention_secs(secs);
        }
    }
    let s = &data.scanner;
    let (library, selection) = (s.library.clone(), s.library_selection.clone());
    crate::scan_library_ui::load_project_entries(app, &library, &selection);
    app.shared
        .ws
        .intercept_client
        .store(data.proxy.ws_intercept_client, Ordering::SeqCst);
    app.shared
        .listen
        .http2
        .store(data.proxy.listener_http2, Ordering::SeqCst);
    app.shared
        .conn
        .http3
        .store(data.proxy.http3, Ordering::SeqCst);
    // Again after the library entries above, which can carry their own
    // `http.http2.enable_http2`: the project's saved switch wins.
    app.shared
        .conn
        .http2
        .store(data.proxy.http2_enabled, Ordering::SeqCst);
    app.shared
        .ws
        .intercept_in_scope
        .store(data.proxy.ws_intercept_in_scope_only, Ordering::SeqCst);
    app.shared
        .ws
        .intercept_server
        .store(data.proxy.ws_intercept_server, Ordering::SeqCst);
    *app.shared.intercept.response_rules.lock() = crate::net::CompiledResponseInterceptRules::new(
        data.proxy.response_rules.clone().unwrap_or_default(),
    );
    *app.shared.listen.redirects.lock() = data
        .proxy
        .redirects
        .iter()
        .map(|(lp, h, p)| {
            let to = net::Redirect {
                host: Some(h.clone()).filter(|host| !host.is_empty()),
                port: Some(*p).filter(|port| *port != 0),
                force_tls: data.proxy.redirects_over_tls.contains(lp),
            };
            (*lp, to)
        })
        .collect();
    // #2157: the project has no password of a certificate file, so a
    // listener with one waits and says so.
    for port in net::restore_listeners_tls(&app.shared, data.proxy.listener_tls.clone()) {
        app.shared.log(&format!(
            "The certificate file of the listener on port {port} is not open, so TLS to it fails: give its password under Settings > Proxy"
        ));
    }
    let specs: Vec<net::ListenerSpec> = data
        .proxy
        .listeners
        .iter()
        .map(|l| net::ListenerSpec {
            bind: l.bind.clone(),
            port: l.port,
            http2: l.http2,
            enabled: l.running,
        })
        .collect();
    if specs != net::listener_specs(&app.shared)
        && let Err(e) = net::set_listeners(&app.shared, specs)
    {
        app.shared
            .log(&format!("Project listeners not restored: {e}"));
    }
    // Issue #508: Repeater's send options are settings and come back even
    // with a settings-only restore. Older files and Restore defaults carry
    // none, so the live options go back to the new-app defaults instead of
    // keeping the previous project's follow mode and cookie processing.
    // The three protocol flags go with them (#802).
    let idle_ms = app.shared.streaming().lock().repeater_idle_ms;
    let options = match &data.repeater_options {
        Some(saved) => crate::repeater_tab_options::restored(saved, idle_ms),
        None => webprobe_core::burp_config::RepeaterOptions {
            streaming_response_timeout_millis: idle_ms,
            ..Default::default()
        },
    };
    crate::repeater_tab_options::set_common(app, &options);
    // #1253: "Behavior when closing result windows" is a setting too; older
    // files and Restore defaults carry none (Burp's defaults: ask).
    app.dash.attacks.close = data
        .intruder_close
        .map(crate::intruder_history::CloseSettings::from_project)
        .unwrap_or_default();
    if !content {
        return;
    }
    // The issue list is replaced: which scan found what goes with it.
    crate::scan::clear_issue_owners(&app.shared);
    crate::scan::audit_log_clear(&app.shared);
    // The old session's tasks were cancelled in `stop_session_work`.
    app.shared.tasks.lock().clear();
    app.shared.scan.close_all_task_runs();
    // #1476: the restored tasks have new ids, taken here before any task
    // is queued; the rows that name a task (Audit log, Logger) follow it
    // to its new one.
    let task_ids = project::RestoredTaskIds::reserve(&data.tasks.scans, &app.shared);
    // #1336 item 3: the opened project's own Audit log, back before a
    // restored task can run and add to it.
    let audit_log: Vec<project::ProjectAuditLogEntry> = data
        .audit_log
        .iter()
        .cloned()
        .map(|mut row| {
            row.task = task_ids.audit_task(row.task);
            row
        })
        .collect();
    project::ProjectAuditLogEntry::restore(&app.shared, &audit_log);
    project::ProjectScanTask::restore_reserved(&data.tasks.scans, &app.shared, &task_ids);
    let l = &data.layout;
    // #1313: a reopened project opens on Dashboard, as in Burp 2026.11.3,
    // which does not restore the selected main tab
    // (`qa/burp-captures-2026-12-10/restart-2026.11.3/`). The saved tab
    // stays in the file for older builds. A QA launch hook (main.rs) wins.
    if content && std::env::var_os("WEBPROBE_TAB").is_none() {
        app.tab = crate::nav::Tab::Dashboard;
    }
    if std::env::var_os("WEBPROBE_PROXY_SUB").is_none()
        && let Some(v) = l.proxy_sub
    {
        app.hist.proxy_sub = v.min(4);
    }
    if let Some(v) = l.target_sub {
        app.target.sub = v.min(3);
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
        app.dash.task = match v {
            0 => crate::dash_view::DashCard::Crawl,
            1 => crate::dash_view::DashCard::Audit,
            _ => crate::dash_view::DashCard::Direct,
        };
    }
    if let Some(v) = l.dock {
        app.detail.dock_sel = if v == 3 { 3 } else { v.min(2) };
    }
    // "Always collapsed" (Settings > Side panel) wins over the saved panel.
    if crate::ui_prefs::with(|p| p.side_panel.always_collapsed) {
        app.detail.dock_sel = 2;
    }
    if let Some(v) = l.split_detail {
        app.detail.split = v.clamp(80.0, 2000.0);
    }
    if let Some(v) = l.rep_split {
        app.repeater.split = v.clamp(0.15, 0.85);
    }
    if let Some(id) = &l.rep_arrangement {
        use crate::tool_state::Arrangement;
        app.repeater.arrangement = Arrangement::from_id(id).unwrap_or_default();
    }
    if let Some(v) = l.map_split {
        app.target.map_split = v.clamp(0.15, 0.85);
    }
    if let Some(v) = l.api_split {
        app.rops.api.response_share = Some(v.clamp(0.1, 0.9));
    }
    if let Some(v) = l.site_map_tabs {
        app.target.site_tabs = v;
    }
    if let Some(v) = l.repeater_tab {
        app.repeater.sel = v;
    }
    let ed = &data.editors;
    app.intr.target = ed.intruder_target.clone();
    app.comparer
        .set_items_with_raws(ed.comparer_items.clone(), &ed.comparer_raws);
    app.comparer.restore_sent(&ed.comparer_sent);
    restore_comparer_view(app, &data.comparer_view);
    if !ed.macro_name.is_empty() {
        app.shell.macro_ed.name = ed.macro_name.clone();
    }
    if !ed.macro_request.is_empty() {
        app.shell.macro_ed.request = ed.macro_request.clone();
    }
    app.sequencer.manual = ed.sequencer_manual.clone();
    // Sequencer: the requests sent to it and the token location. The
    // captured tokens are not in the file (cleared with the old session).
    let seq = &data.sequencer;
    app.sequencer.requests = seq.requests.iter().map(|h| h.to_entry()).collect();
    app.sequencer.req_sel = seq.selected.filter(|i| *i < seq.requests.len());
    app.sequencer.loc = seq.location.min(2);
    if !seq.selector.is_empty() {
        app.sequencer.selector = seq.selector.clone();
    }
    app.sequencer.field = seq.field.clone();
    let rule = seq.custom_rule.clone();
    app.sequencer.custom = rule
        .and_then(|rule| serde_json::from_value(rule).ok())
        .unwrap_or_else(|| {
            // Older builds had an expression whose dot ends at a line break.
            let line = if seq.custom.contains('.') {
                "(?-s)"
            } else {
                ""
            };
            crate::extract_form::ExtractForm::of_regex(format!("{line}{}", seq.custom))
        });
    app.sequencer.ignore_abnormal = !seq.keep_abnormal_length;
    // Intruder (#663: every tab) and Decoder buffers.
    for v in app.intr.tabs.parked.iter_mut().flatten() {
        v.stop_attack();
    }
    app.intr.tabs = Default::default();
    // The shown tab's target is the editors' (as in older files).
    let active_target = ed.intruder_target.clone();
    apply_project_intruder(&app.shared, &mut app.intr, &data.intruder, &active_target);
    {
        let mut views: Vec<(String, crate::IntruderView)> = data
            .intruder_tabs
            .iter()
            .map(|p| {
                let mut v = crate::IntruderView {
                    target: p.target.clone(),
                    ..Default::default()
                };
                apply_project_intruder(&app.shared, &mut v, p, &p.target);
                (tab_title(&p.tab_name), v)
            })
            .collect();
        let at = data.intruder_active.unwrap_or(0).min(views.len());
        views.insert(
            at,
            (
                tab_title(&data.intruder.tab_name),
                std::mem::take(&mut app.intr),
            ),
        );
        app.intr.set_tabs(views, at);
    }
    // #1253: the old session's attacks stop; the saved ones come back,
    // their windows closed, reachable from the Dashboard.
    app.dash.attacks.clear();
    for a in &data.intruder_attacks {
        if let Some(e) = attack_of_project(&app.shared, a) {
            app.dash.attacks.push(e);
        }
    }
    // #958: the exact bytes where they were saved, else the text.
    app.decoder.input =
        project::ProjectDecoder::decode(&data.decoder.input, data.decoder.input_b64.as_deref());
    app.decoder.output =
        project::ProjectDecoder::decode(&data.decoder.output, data.decoder.output_b64.as_deref());
    app.decoder.made_from.clone_from(&app.decoder.input);
    app.decoder.selected = None;
    app.decoder.hex_edit.clear();
    app.decoder.form = None;
    // A message, a half-run recipe and what the saved lists said are about
    // the project that was open before.
    app.decoder.pending.clear();
    app.decoder.error.clear();
    app.decoder.saved.forget();
    app.shell.saved_actions.forget();
    // Issue #508: the conversion stages below the input come back too.
    app.decoder.chain = data
        .decoder
        .steps
        .iter()
        .map(|s| crate::tool_state::DecoderStage {
            bytes: project::ProjectDecoder::decode(&s.output, s.output_b64.as_deref()),
            hex: s.hex,
            step: (s.op.as_deref()).map(webprobe_core::steps::Step::from_saved_op),
            part: s.part,
        })
        .collect();
    // Organizer.
    let organizer_slot = app.shared.organizer();
    let mut org = organizer_slot.lock();
    org.items = data
        .organizer
        .iter()
        .map(project::session_organizer_item)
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
    let view = &data.organizer_view;
    let coll_ok = view.collection == 0 || org.collections.iter().any(|c| c.id == view.collection);
    app.org.coll = if coll_ok { view.collection } else { 0 };
    app.org.search = view.search.clone();
    app.org.by_method = view.by_method;
    app.org.tab = view.tab;
    app.org.sel = view
        .selected
        .filter(|id| org.items.iter().any(|i| i.id == *id));
    // The first Organizer render resets `tab` unless `tab_coll` matches the
    // selected collection; pin it to the restored one so the saved tab survives.
    app.org.tab_coll = app.org.coll;
    drop(org);
    apply_history_filter(&mut app.hist.filter, &data.history_filter);
    app.log.filter.text = data.logger_filter.text.clone();
    app.log.filter.tool = data.logger_filter.tool.clone();
    app.log.filter.status_class = data.logger_filter.status_class;
    app.log.filter.mime = data.logger_filter.mime.clone();
    app.log.filter.methods = data.logger_filter.by_method;
    app.log.filter.ticks = data.logger_filter.ticks;
    app.target.site_filter.text = data.site_filter.text.clone();
    app.target.site_filter.in_scope_only = data.site_filter.in_scope_only;
    app.target.site_filter.hide_unrequested = data.site_filter.hide_unrequested;
    app.target.site_filter.rules = data.site_filter.rules.clone();
    // Logger: replace even an empty saved list, otherwise rows from the
    // previous project survive. Reset body-retention bookkeeping as well.
    {
        // A new revision, so the Logger view rebuilds its rows.
        let mut log = app.log.store.lock();
        log.on = data.logger_filter.logging_on;
        // NX-15: these rows are saved ones, not new traffic to export.
        log.loaded += 1;
        let rows = data.logger.iter().map(|e| crate::logger::LogEntry {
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
            // Issue #508: the row's tool and, for a proxy row, the
            // history item it mirrors (its messages). Older files,
            // which saved neither, take the tool from `tool`.
            source: if e.source.is_empty() {
                e.tool.to_ascii_lowercase()
            } else {
                e.source.clone()
            },
            hist_id: e.hist_id,
            https: e.https,
            note: e.note.clone().unwrap_or_default(),
            highlight: e.highlight,
            item_uuid: e.item_uuid.clone(),
            task: task_ids.logger_task(e.task),
            param_count: e.param_count,
            timing: (e.timing).map(|(sent_ms, start_nanos, end_nanos)| {
                webprobe_core::hist::Timing {
                    sent_ms,
                    start_nanos,
                    end_nanos,
                    connection: 0,
                }
            }),
            ..Default::default()
        });
        // A row for an item of the history is read from it again (#1696).
        log.restore(&app.shared.history, rows);
        log.logger.capture = data.logger_filter.capture.clone().unwrap_or_default();
        log.seen = app.shared.history.max_id();
        drop(log);
        app.log.sel = None;
    }
}

fn history_filter_to_project(
    f: &crate::history_filter::HistoryFilter,
) -> project::ProjectHistoryFilter {
    project::ProjectHistoryFilter {
        text: f.text.clone(),
        regex: f.regex,
        case_sensitive: f.case_sensitive,
        negative: f.negative,
        method: f.method.clone(),
        status: f.status.clone(),
        mime: f.mime.clone(),
        in_scope_only: f.in_scope_only,
        enabled: f.enabled,
        show_html: f.show_html,
        show_script: f.show_script,
        show_xml: f.show_xml,
        show_css: f.show_css,
        show_other_text: f.show_other_text,
        show_images: f.show_images,
        show_flash: f.show_flash,
        show_other_binary: f.show_other_binary,
        show_status: f.show_status,
        hide_specific: f.hide_specific,
        hide_items: f.hide_items.clone(),
        show_specific: f.show_specific,
        show_items: f.show_items.clone(),
        only_commented: f.only_commented,
        only_highlighted: f.only_highlighted,
        hide_without_response: f.hide_without_response,
        only_parameterized: f.only_parameterized,
        hidden_sources: net::HistSource::ALL
            .iter()
            .zip(f.show_sources.iter())
            .filter(|(_, on)| !**on)
            .map(|(s, _)| s.key().to_string())
            .collect(),
        by_method: f.by_method,
    }
}

fn apply_history_filter(
    f: &mut crate::history_filter::HistoryFilter,
    p: &project::ProjectHistoryFilter,
) {
    f.text = p.text.clone();
    f.regex = p.regex;
    f.case_sensitive = p.case_sensitive;
    f.negative = p.negative;
    f.method = p.method.clone();
    f.status = p.status.clone();
    f.mime = p.mime.clone();
    f.in_scope_only = p.in_scope_only;
    f.enabled = p.enabled;
    f.show_html = p.show_html;
    f.show_script = p.show_script;
    f.show_xml = p.show_xml;
    f.show_css = p.show_css;
    f.show_other_text = p.show_other_text;
    f.show_images = p.show_images;
    f.show_flash = p.show_flash;
    f.show_other_binary = p.show_other_binary;
    f.show_status = p.show_status;
    f.hide_specific = p.hide_specific;
    f.hide_items = p.hide_items.clone();
    f.show_specific = p.show_specific;
    f.show_items = p.show_items.clone();
    f.only_commented = p.only_commented;
    f.only_highlighted = p.only_highlighted;
    f.hide_without_response = p.hide_without_response;
    f.only_parameterized = p.only_parameterized;
    f.by_method = p.by_method;
    for (i, source) in net::HistSource::ALL.iter().enumerate() {
        f.show_sources[i] = !p
            .hidden_sources
            .iter()
            .any(|name| net::HistSource::parse(name) == Some(*source));
    }
}

/// The comparison window is derived: the saved choice is which items, which
/// unit, Text or Hex, and whether it was open. The diff is computed again,
/// when the Comparer is drawn.
fn restore_comparer_view(app: &mut App, view: &project::ProjectComparerView) {
    // A restore switches projects: clear the previous project's comparison
    // before deciding whether this one had any window to rebuild.
    app.comparer.window = None;
    app.comparer.result = None;
    app.comparer.scroll = egui::Vec2::ZERO;
    let n = app.comparer.items.len();
    app.comparer.sel1 = view.sel1.filter(|i| *i < n);
    app.comparer.sel2 = view.sel2.filter(|i| *i < n);
    app.comparer.sync = view.sync;
    app.comparer.hex = view.hex;
    app.comparer.inline = view.inline;
    app.comparer.by_meaning = false;
    app.comparer.unit_label = match view.unit.as_str() {
        "Bytes" => "Bytes",
        "Characters" => "Characters",
        _ => "Words",
    };
    if !view.window_open {
        return;
    }
    let (Some(a), Some(b)) = (app.comparer.sel1, app.comparer.sel2) else {
        return;
    };
    app.comparer.reopen(a, b, view.bytes);
}

/// Said where a project's size and contents are shown, of a database of the
/// format before this build's.
pub const OLDER_LAYOUT: &str = "This file has the older layout: Save as under a new name ending in .wpdb writes the faster one.";

pub fn project_controls(app: &mut App, ui: &mut Ui) {
    if !app.proj.status.is_empty() {
        hint(ui, &app.proj.status);
    }
    if project::db::has_older_layout(std::path::Path::new(&app.proj.path)) {
        hint(ui, OLDER_LAYOUT);
    }
    crate::kept_ui::controls(app, ui);
    burp_options_json(app, ui);
}

/// A saved Intruder tab's title; older files have none.
fn tab_title(name: &str) -> String {
    if name.trim().is_empty() {
        "1".into()
    } else {
        name.to_string()
    }
}

/// One Intruder tab as the project file keeps it (#663: each tab).
fn project_intruder_of(v: &crate::IntruderView, name: &str) -> project::ProjectIntruder {
    project::ProjectIntruder {
        attack: attack_name(v.attack).into(),
        host: String::new(),
        port: 0,
        https: v.https,
        base_request: v.req.clone(),
        text_tags: v.text_tags.clone(),
        payload_sets: v.sets.clone(),
        // [`Recorded`] puts them in.
        results: Vec::new(),
        sources: v.sources.clone(),
        settings: Some(v.x.settings.clone()),
        // The attack's own captured settings, not the editor's. Editing
        // grep items after the attack must not relabel these rows.
        run_settings: v.x.run.as_ref().map(|s| s.settings.clone()),
        extension_processors: v.ext_proc.clone(),
        processing_rules: v.rules.clone(),
        update_host: Some(v.update_host),
        tab_name: name.to_string(),
        target: v.target.clone(),
    }
}

/// Put a saved Intruder tab into `v`; `target` is the tab's target, which
/// the saved attack's rows are restored against.
fn apply_project_intruder(
    shared: &webprobe_core::net::Shared,
    v: &mut crate::IntruderView,
    p: &project::ProjectIntruder,
    target: &str,
) {
    if let Some(a) = attack_of(&p.attack) {
        v.attack = a;
    }
    v.req = p.base_request.clone();
    v.text_tags = p.text_tags.clone();
    v.https = p.https;
    v.sets = if p.payload_sets.is_empty() {
        vec![String::new()]
    } else {
        p.payload_sets.clone()
    };
    v.set_sel = 0;
    // Payload types and attack settings (older files: simple lists, defaults).
    v.sources = p.sources.clone();
    v.x.settings = p.settings.clone().unwrap_or_default();
    v.ext_proc = p.extension_processors.clone();
    v.rules = p.processing_rules.clone();
    webprobe_core::intruder::fold_extension_processors(&mut v.rules, &mut v.ext_proc);
    v.update_host = p.update_host.unwrap_or(true);
    // Issue #508: the saved attack's rows come back as a finished attack,
    // shown in the results window. An attack already running keeps its own.
    // A template or target that no longer parses leaves the results out
    // with a line in the log. Rows are labeled from the attack's captured
    // settings when the file has them, else from the editor settings.
    if v.x.run.is_none() && !p.results.is_empty() {
        v.x.run = restored_run(shared, p, v.attack, target, &v.x.settings);
    }
}

/// An attack's rows as the project file keeps them (issue #508).
fn project_results_of(
    s: &webprobe_core::intruder_run::RunState,
) -> Vec<project::ProjectIntruderResult> {
    s.snapshot_rows()
        .iter()
        .map(|row| project::ProjectIntruderResult {
            number: row.number,
            payloads: row.payloads.clone(),
            status: row.status.clone(),
            length: row.length,
            ms: row.ms.min(u64::MAX as u128) as u64,
            error: row.error,
            attempts: row.attempts,
            request_b64: webprobe_core::util::b64_encode(&row.request),
            response_b64: row.response.as_deref().map(webprobe_core::util::b64_encode),
            matches: row.matches.iter().map(|n| *n > 0).collect(),
            match_counts: row.matches.clone(),
            extracts: row.extracts.clone(),
            reflected: row.reflected.iter().map(|n| *n > 0).collect(),
            reflected_counts: row.reflected.clone(),
            first_byte_ms: row.first_byte_ms,
            why: row.why.clone(),
            comment: row.comment.clone(),
            highlight: row.highlight,
            redirects: (row.redirects.iter())
                .map(|r| project::ProjectIntruderRedirect {
                    response_b64: webprobe_core::util::b64_encode(&r.response),
                    host: r.to.0.clone(),
                    port: r.to.1,
                    https: r.to.2,
                    request_b64: webprobe_core::util::b64_encode(&r.request),
                })
                .collect(),
        })
        .collect()
}

/// The saved counts, or 1 for what an older file only says was found.
fn counts(counts: &[u32], found: &[bool]) -> Vec<u32> {
    if counts.len() == found.len() {
        return counts.to_vec();
    }
    found.iter().map(|f| u32::from(*f)).collect()
}

/// A saved attack's rows as a finished attack against `target` (issue
/// #508). A template or target that no longer parses leaves the results
/// out with a line in the log. Rows are labeled from the attack's captured
/// settings when the file has them, else from `editor`.
fn restored_run(
    shared: &webprobe_core::net::Shared,
    p: &project::ProjectIntruder,
    kind: webprobe_core::intruder::AttackType,
    target: &str,
    editor: &webprobe_core::intruder_run::AttackSettings,
) -> Option<std::sync::Arc<webprobe_core::intruder_run::RunState>> {
    let Some(target) = webprobe_core::intruder_run::parse_target(target) else {
        shared.log(&format!(
            "Saved Intruder results not restored: invalid target '{}'",
            target
        ));
        return None;
    };
    let template = match webprobe_core::intruder::Template::parse(&p.base_request) {
        Ok(template) => template,
        Err(e) => {
            shared.log(&format!("Saved Intruder results not restored: {e}"));
            return None;
        }
    };
    let b64 = |t: &str| webprobe_core::util::b64_decode(t).unwrap_or_default();
    let rows = p
        .results
        .iter()
        .map(|r| webprobe_core::intruder_run::ResultRow {
            number: r.number,
            payloads: r.payloads.clone(),
            status: r.status.clone(),
            length: r.length,
            ms: r.ms as u128,
            error: r.error,
            attempts: r.attempts,
            request: b64(&r.request_b64),
            response: r.response_b64.as_deref().map(b64),
            matches: counts(&r.match_counts, &r.matches),
            extracts: r.extracts.clone(),
            reflected: counts(&r.reflected_counts, &r.reflected),
            first_byte_ms: r.first_byte_ms,
            why: r.why.clone(),
            comment: r.comment.clone(),
            highlight: r.highlight.filter(|k| *k < 9),
            redirects: (r.redirects.iter())
                .map(|r| webprobe_core::intruder_run::Redirected {
                    response: b64(&r.response_b64),
                    to: (r.host.clone(), r.port, r.https),
                    request: b64(&r.request_b64),
                })
                .collect(),
        })
        .collect();
    let settings = p.run_settings.clone().unwrap_or_else(|| editor.clone());
    Some(webprobe_core::intruder_run::RunState::restored(
        template, kind, target, settings, rows,
    ))
}

/// #1253: an attack of the history as the project file saves it.
fn project_attack_of(e: &crate::intruder_history::AttackEntry) -> project::ProjectIntruderAttack {
    let s = &e.run;
    let (host, port, https) = &s.target;
    project::ProjectIntruderAttack {
        number: e.number,
        title: e.title.clone(),
        attack: project::ProjectIntruder {
            attack: attack_name(s.kind).into(),
            https: *https,
            base_request: s.template.marked_text(),
            text_tags: s.settings.text_tags.clone(),
            results: Vec::new(),
            settings: Some(s.settings.clone()),
            run_settings: Some(s.settings.clone()),
            target: crate::intruder_history::target_text(host, *port, *https),
            ..Default::default()
        },
    }
}

/// #1253: a saved attack back in the history (saved, its window closed).
fn attack_of_project(
    shared: &webprobe_core::net::Shared,
    a: &project::ProjectIntruderAttack,
) -> Option<crate::intruder_history::AttackEntry> {
    let p = &a.attack;
    let kind = attack_of(&p.attack).unwrap_or(webprobe_core::intruder::AttackType::Sniper);
    let editor = p.settings.clone().unwrap_or_default();
    let run = restored_run(shared, p, kind, &p.target, &editor)?;
    Some(crate::intruder_history::AttackEntry::new(
        a.number,
        a.title.clone(),
        run,
        true,
    ))
}

/// A project path in `dir` that is not the default project file.
pub fn temporary_project_path(dir: &std::path::Path, pid: u32, now: u64) -> std::path::PathBuf {
    dir.join(format!("webprobe-temporary-{pid}-{now}.json"))
}

#[cfg(test)]
mod size_warning_tests {
    use super::size_warning;
    use webprobe_core::project::MAX_PROJECT_FILE_BYTES as MAX;

    #[test]
    fn a_small_project_is_not_warned_and_resets_the_step() {
        assert_eq!(size_warning(MAX / 2, 0), (0, None));
        assert_eq!(size_warning(MAX / 2, 17), (0, None));
    }

    #[test]
    fn a_large_project_is_warned_once_per_step() {
        let (step, text) = size_warning(MAX / 4 * 3, 0);
        assert_eq!(step, 15);
        let text = text.expect("warned at three quarters");
        assert!(text.contains(".wpdb") && text.contains("MB"), "{text}");
        // The same size at the next autosave: no second warning.
        assert_eq!(size_warning(MAX / 4 * 3 + 1, step), (15, None));
        // Grown by another twentieth: warned again.
        let (step, text) = size_warning(MAX / 20 * 16 + MAX / 40, step);
        assert_eq!(step, 16);
        assert!(text.is_some());
    }
}
