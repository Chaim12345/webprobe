//! R-16 library/editor and explicit, worker-backed HTTP-history preview.
use eframe::egui::{self, RichText, Ui};
use std::{
    sync::{Arc, mpsc},
    time::Duration,
};
use webprobe_core::{
    bambda::{Exchange, Program, RowResult},
    bambda_library::{Function, Script, Store},
    history::Which,
    net,
};

const FILTER: &str = "if (!requestResponse.hasResponse()) return false;\nreturn requestResponse.response().statusCode() >= 400;";
const CHECK: &str = "if (!requestResponse.hasResponse()) return null;\nif (!requestResponse.response().hasHeader(\"X-Debug\")) return null;\nreturn AuditResult.auditResult(AuditIssue.auditIssue(\"Debug header in response\", \"The response carries an X-Debug header.\", null, requestResponse.request().url(), AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN, null, null, AuditIssueSeverity.LOW));";
const ACTIVE_CHECK: &str = "HttpRequest probe = insertionPoint.buildHttpRequestWithPayload(ByteArray.byteArray(\"wp'\\\"<probe>\"));\nHttpRequestResponse got = http.sendRequest(probe);\nif (got.response() == null || !got.response().bodyToString().contains(\"wp'\\\"<probe>\")) return null;\nreturn AuditResult.auditResult(AuditIssue.auditIssue(\"Input reflected unencoded\", \"The \" + insertionPoint.name() + \" insertion point returns quotes and angle brackets unencoded.\", null, requestResponse.request().url(), AuditIssueSeverity.LOW, AuditIssueConfidence.TENTATIVE, null, null, AuditIssueSeverity.LOW, got));";
/// #1205: a custom action's starting code: what it logs is its output.
const ACTION: &str = "var request = requestResponse.request();\napi.logging().logToOutput(request.method() + \" \" + request.url());\napi.logging().logToOutput(\"Parameters: \" + request.parameters().size());\nif (requestResponse.hasResponse()) {\n    api.logging().logToOutput(\"Status: \" + requestResponse.response().statusCode());\n}\nreturn null;";
/// A site map filter's starting code: it gets `node`, a `SiteMapNode`.
const SITE_MAP_FILTER: &str = "var requestResponse = node.requestResponse();\nif (!requestResponse.hasResponse()) return false;\nreturn requestResponse.response().statusCode() >= 400;";
const COLUMN: &str = "if (!requestResponse.hasResponse()) return \"\";\nreturn requestResponse.response().headerValue(\"Server\");";

/// The public result-state seam: failed jobs never replace a good snapshot.
#[derive(Default)]
pub struct Preview {
    pub rows: Vec<RowResult>,
    pub label: String,
    pub error: Option<String>,
    pub skipped: usize,
}
impl Preview {
    pub fn complete(&mut self, label: String, result: Result<(Vec<RowResult>, usize), String>) {
        match result {
            Ok((rows, skipped)) => {
                self.rows = rows;
                self.label = label;
                self.skipped = skipped;
                self.error = None;
            }
            Err(error) => self.error = Some(error),
        }
    }
}

#[derive(Default)]
pub struct State {
    loaded: bool,
    pub(crate) scripts: Vec<Script>,
    /// R-16: the filter and custom-column runs of the History, Logger and
    /// WebSocket tables. They live here so no `App` field is added (ADR 0002).
    pub tables: crate::bambda_tables::Tables,
    editor: Option<Script>,
    import_path: String,
    export_path: String,
    /// #1008: the library table's Search text, and each saved script's
    /// "Date last modified" (unix seconds) read at reload.
    search: String,
    modified: std::collections::HashMap<String, u64>,
    confirm_replace: bool,
    confirm_delete: bool,
    confirm_discard: bool,
    trusted: bool,
    status: String,
    load_errors: Vec<String>,
    pending: Option<mpsc::Receiver<Job>>,
    preview: Preview,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}
struct Job {
    label: String,
    result: Result<(Vec<RowResult>, usize), String>,
    /// S-03: issues a reported passive-check run added to the issue list.
    reported: Option<usize>,
    /// What to say when the job is done, when it is not a preview.
    note: Option<String>,
}

fn store() -> Store {
    Store::new(
        webprobe_core::paths::Lookup::process()
            .data_dir()
            .join("bambda-library"),
    )
}
impl State {
    /// Load the library once without visiting this page: the tables' Bambda
    /// pickers list the saved scripts.
    pub fn ensure_loaded(&mut self) {
        if !self.loaded {
            self.reload();
        }
    }

    fn reload(&mut self) {
        self.loaded = true;
        match store().load() {
            Ok(report) => {
                let store = store();
                self.modified = report
                    .scripts
                    .iter()
                    .filter_map(|s| {
                        let t = store
                            .modified(s)?
                            .duration_since(std::time::UNIX_EPOCH)
                            .ok()?;
                        Some((s.id.clone(), t.as_secs()))
                    })
                    .collect();
                self.scripts = report.scripts;
                self.load_errors = report.errors;
            }
            Err(error) => self.load_errors = vec![error.to_string()],
        }
    }
    /// #1205: the saved custom actions, in library order.
    pub fn custom_actions(&mut self) -> Vec<Script> {
        self.ensure_loaded();
        self.scripts
            .iter()
            .filter(|s| s.function == Function::CustomAction)
            .cloned()
            .collect()
    }

    /// #1205: open the editor on a new custom action.
    pub fn new_action(&mut self) {
        self.ensure_loaded();
        self.select(new_script(Function::CustomAction));
    }

    /// Re-read the library from disk (after an action was saved elsewhere).
    pub fn refresh(&mut self) {
        self.reload();
    }

    fn select(&mut self, script: Script) {
        self.editor = Some(script);
        self.confirm_replace = false;
        self.confirm_delete = false;
        self.confirm_discard = false;
        self.trusted = false;
    }
    fn poll(&mut self) {
        let result = self.pending.as_ref().map(|rx| rx.try_recv());
        match result {
            Some(Ok(job)) => {
                if let Some(note) = job.note {
                    self.status = note;
                } else if let Some(n) = job.reported {
                    self.status = webprobe_core::util::plurals(format!(
                        "The check raised {n} issue(s) on the previewed exchanges; new ones are in the issue list as \"Bambda generated issue\"."
                    ));
                }
                self.preview.complete(job.label, job.result);
                self.pending = None;
                if let Some(worker) = self.worker.take() {
                    let _ = worker.join();
                }
            }
            Some(Err(mpsc::TryRecvError::Disconnected)) => {
                self.preview.complete(String::new(), Err("The preview worker ended without a result. The previous successful snapshot is unchanged.".into()));
                self.pending = None;
                if let Some(worker) = self.worker.take() {
                    let _ = worker.join();
                }
            }
            _ => {}
        }
    }
    /// Compile the editor's script and run it over recent HTTP history.
    /// `report`: for a passive scan check, also add what it raises to the
    /// issue list (S-03).
    fn preview(&mut self, shared: Arc<net::Shared>, ctx: egui::Context, report: bool) {
        self.cancelled
            .store(false, std::sync::atomic::Ordering::Relaxed);
        let cancelled = self.cancelled.clone();
        let Some(script) = self.editor.clone() else {
            return;
        };
        let (tx, rx) = mpsc::sync_channel(1);
        self.pending = Some(rx);
        self.worker = Some(webprobe_core::util::spawn_contained(
            "bambda-preview",
            move || {
                let result = (|| {
                    let java = webprobe_core::jdk::java_fetching().map_err(|e| e.to_string())?;
                    let api =
                        webprobe_core::maven::montoya_jar_fetching().map_err(|e| e.to_string())?;
                    if script.function.is_active() {
                        // An active check sends requests during a scan, so
                        // there is nothing to preview on history: this
                        // checks that it compiles.
                        let dir = std::env::temp_dir().join(format!(
                            "webprobe-bambda-compile-{}-{}",
                            std::process::id(),
                            webprobe_core::util::rnd_id(6)
                        ));
                        let built = webprobe_core::bambda_active::build(&java, &api, &script, &dir);
                        let _ = std::fs::remove_dir_all(&dir);
                        built.map_err(|e| e.to_string())?;
                        if !report {
                            return Ok((
                                Vec::new(),
                                0,
                                None,
                                Some("The active check compiles.".to_string()),
                            ));
                        }
                        // A test run: once against the newest recorded
                        // request, sending real requests to its host.
                        let entry = test_target(&shared).ok_or(
                            "HTTP history has no request in scope to test the check against",
                        )?;
                        let run = webprobe_core::bambda_active::test_run(&shared, &script, &entry)
                            .map_err(|e| e.to_string())?;
                        let raised = run.issues.len();
                        webprobe_core::scan::add_issues(&shared, run.issues);
                        return Ok((
                            Vec::new(),
                            0,
                            Some(raised),
                            Some(webprobe_core::util::plurals(format!(
                                "Test run against {} {}{}: {} insertion point(s), {} request(s) sent, {raised} issue(s) raised{}",
                                entry.method,
                                entry.host,
                                entry.path,
                                run.points,
                                run.requests,
                                if raised > 0 {
                                    " (added to the issue list)."
                                } else {
                                    "."
                                }
                            ))),
                        ));
                    }
                    let program = Program::compile_cancellable(
                        &java,
                        &api,
                        script.function.kind(),
                        &script.source,
                        Duration::from_secs(60),
                        cancelled,
                    )
                    .map_err(|e| e.to_string())?;
                    let mut rows = Vec::new();
                    let mut skipped = 0;
                    let cap = if report {
                        webprobe_core::bambda::MAX_TABLE_ROWS
                    } else {
                        20
                    };
                    let history = shared.history.newest(Which::All, cap, |_| true);
                    for entry in &history {
                        let size = entry
                            .req_raw
                            .len()
                            .saturating_add(entry.resp_raw.as_ref().map_or(0, |b| b.len()))
                            .saturating_add(entry.host.len());
                        if size > webprobe_core::bambda::MAX_RAW_BATCH_BYTES {
                            skipped += 1;
                            continue;
                        }
                        rows.push(Exchange {
                            id: entry.id,
                            host: entry.host.clone(),
                            port: entry.port,
                            secure: entry.https,
                            request: entry.req_raw.to_vec(),
                            response: entry.resp_raw.as_ref().map(|b| b.to_vec()),
                            item: Some(webprobe_core::ext_calls::history_item_meta(entry)),
                        });
                    }
                    let results = program
                        .evaluate_chunked(&rows, Duration::from_secs(10))
                        .map_err(|e| e.to_string())?;
                    let skipped = skipped + results.skipped_ids.len();
                    if !report || script.function != Function::ScanCheckPassive {
                        return Ok((results.rows, skipped, None, None));
                    }
                    // The same results, read as a check's verdicts.
                    let copy: Vec<RowResult> = results
                        .rows
                        .iter()
                        .map(|r| RowResult {
                            id: r.id,
                            value: r.value.clone(),
                            error: r.error.clone(),
                        })
                        .collect();
                    let outcome = webprobe_core::bambda::Outcome::interpret(
                        webprobe_core::bambda::Kind::PassiveCheck,
                        copy,
                        Vec::new(),
                    );
                    let mut issues = Vec::new();
                    for (id, found) in &outcome.issues {
                        if let Some(entry) = history.iter().find(|e| e.id == *id) {
                            issues.extend(
                                found
                                    .iter()
                                    .map(|f| webprobe_core::bambda_scan::issue(entry, f)),
                            );
                        }
                    }
                    let raised = issues.len();
                    webprobe_core::scan::add_passive_issues(&shared, issues);
                    Ok((results.rows, skipped, Some(raised), None))
                })();
                let (result, reported, note) = match result {
                    Ok((rows, skipped, reported, note)) => (Ok((rows, skipped)), reported, note),
                    Err(e) => (Err(e), None, None),
                };
                let _ = tx.send(Job {
                    label: script.name,
                    result,
                    reported,
                    note,
                });
                ctx.request_repaint();
            },
        ));
    }
}

impl Drop for State {
    fn drop(&mut self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// #1008: the New menu: Burp's script types, each with its starting code.
const NEW_SCRIPTS: &[(&str, Function)] = &[
    ("Filter", Function::ViewFilter),
    ("Custom column", Function::CustomColumn),
    ("Passive scan check", Function::ScanCheckPassive),
    ("Active scan check", Function::ScanCheckActive),
    ("Custom action", Function::CustomAction),
];

/// A new script of `function` with its starting code.
fn new_script(function: Function) -> Script {
    let (name, source) = match function {
        Function::ViewFilter => ("Untitled filter", FILTER),
        Function::CustomColumn => ("Untitled column", COLUMN),
        Function::ScanCheckPassive => ("Untitled scan check", CHECK),
        Function::CustomAction => ("Untitled action", ACTION),
        _ => ("Untitled active check", ACTIVE_CHECK),
    };
    let mut script = Script::new(name.into(), function, source.into());
    script.location = function.location();
    script
}

/// "Date last modified" as Burp's tables show a time ("22:05:18 15 Nov
/// 2026"); kept here so this page needs nothing from `ui`.
fn modified_label(ts: u64) -> String {
    const M: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    match time::OffsetDateTime::from_unix_timestamp(ts as i64) {
        Ok(t) => format!(
            "{:02}:{:02}:{:02} {} {} {}",
            t.hour(),
            t.minute(),
            t.second(),
            t.day(),
            M[(u8::from(t.month()) - 1) as usize],
            t.year()
        ),
        Err(_) => String::new(),
    }
}

/// The library table's rows for `search`: scripts whose name, function or
/// location contains it (any case); all of them when it is empty.
pub(crate) fn library_rows<'a>(scripts: &'a [Script], search: &str) -> Vec<&'a Script> {
    let needle = search.trim().to_lowercase();
    scripts
        .iter()
        .filter(|s| {
            needle.is_empty()
                || s.name.to_lowercase().contains(&needle)
                || s.function.label().to_lowercase().contains(&needle)
                || s.location.label().to_lowercase().contains(&needle)
        })
        .collect()
}

pub fn show(app: &mut crate::App, ui: &mut Ui) {
    let shared = app.shared.clone();
    let state = &mut app.bambdas;
    if !state.loaded {
        state.reload();
    }
    state.poll();
    let busy = state.pending.is_some();
    if busy {
        ui.ctx().request_repaint_after(Duration::from_millis(100));
    }
    egui::ScrollArea::vertical().id_salt("bambda_library_page").show(ui, |ui| {
        ui.heading("Bambda library");
        ui.label("Java filters, custom columns and scan checks (passive and active). Preview here; apply a saved filter or column to the HTTP history, Logger or WebSockets history table from that table's own Bambda row. A scan check can be run on history here, or enabled to run after every scan.");
        ui.add_space(4.0);
        ui.label(RichText::new("Scripts can access your files and network. Importing or saving never runs code. Only preview code you trust.").color(crate::theme::bad()));
        ui.add_enabled_ui(!busy, |ui| {
            let dirty = state.editor.as_ref().is_some_and(|editor| !state.scripts.iter().any(|saved| saved == editor));
            if dirty { ui.checkbox(&mut state.confirm_discard, "Discard unsaved editor changes when creating, selecting or importing another script"); }
            let allow_switch = !dirty || state.confirm_discard;
            // #1008: Burp's library landing: New (the four script types) and
            // Import, then the saved scripts table with Search.
            let mut created = None;
            let mut import_reload = false;
            ui.horizontal(|ui| {
                ui.add_enabled_ui(allow_switch, |ui| {
                    ui.menu_button("New", |ui| {
                        for (label, kind) in NEW_SCRIPTS {
                            if ui.button(*label).clicked() {
                                created = Some(new_script(*kind));
                                ui.close();
                            }
                        }
                    });
                });
                ui.label(".bambda file:");
                crate::file_chooser::path_field(ui, "bambda_import", &mut state.import_path, "Path to a .bambda file", 330.0, crate::file_chooser::Mode::Open);
                if ui.button("Import").on_hover_text("Adds the file to the library as it is. Nothing is run.").clicked() {
                    match store().import(std::path::Path::new(state.import_path.trim())) {
                        Ok(script) => {
                            state.status = format!("Imported \"{}\" into the library. No code was executed.", script.name);
                            import_reload = true;
                        }
                        Err(e) => state.status = e.to_string(),
                    }
                }
                if ui.add_enabled(allow_switch, egui::Button::new("Open in editor")).on_hover_text("Opens the file in the editor without saving it to the library.").clicked() {
                    match Script::load(std::path::Path::new(state.import_path.trim())) {
                        Ok(script) => { state.select(script); state.status = "Opened in the editor, not executed or saved. Review it, then Save to library. Existing IDs require replacement confirmation.".into(); }
                        Err(e) => state.status = e.to_string(),
                    }
                }
                if ui.button("Reload library").clicked() { state.reload(); }
            });
            if let Some(script) = created { state.select(script); }
            if import_reload { state.reload(); }
            let shown = library_rows(&state.scripts, &state.search);
            ui.horizontal(|ui| {
                ui.label("Search:");
                ui.add(egui::TextEdit::singleline(&mut state.search).desired_width(220.0).hint_text("Name, function or location"));
                ui.label(format!("Showing {} of {} saved scripts", shown.len(), state.scripts.len()));
            });
            let shown: Vec<Script> = shown.into_iter().cloned().collect();
            egui::ScrollArea::vertical().id_salt("bambda_library_list").max_height(160.0).show(ui, |ui| {
                let mut selected = None;
                egui::Grid::new("bambda_library_grid").striped(crate::ui_prefs::striped()).show(ui, |ui| {
                    ui.strong("Name"); ui.strong("Function"); ui.strong("Location"); ui.strong("Date last modified"); ui.end_row();
                    for script in &shown {
                        let active = state.editor.as_ref().is_some_and(|e| e.id == script.id);
                        if ui.add_enabled_ui(allow_switch, |ui| ui.selectable_label(active, &script.name)).inner.on_hover_text(&script.id).clicked() { selected = Some(script.clone()); }
                        ui.label(script.function.label());
                        ui.label(script.location.label());
                        ui.label(state.modified.get(&script.id).map(|t| modified_label(*t)).unwrap_or_default());
                        ui.end_row();
                    }
                });
                if state.scripts.is_empty() {
                    ui.label(RichText::new("No saved scripts yet. Use New to write one, or Import a .bambda file.").color(crate::theme::ink_dim()));
                }
                if let Some(script) = selected { state.select(script); }
            });
            ui.separator();
            if let Some(script) = &mut state.editor {
                ui.horizontal(|ui| {
                    ui.label("Name:"); ui.add(egui::TextEdit::singleline(&mut script.name).desired_width(300.0));
                    egui::ComboBox::from_id_salt("bambda_function").selected_text(script.function.label()).show_ui(ui, |ui| {
                        ui.selectable_value(&mut script.function, Function::ViewFilter, "View filter");
                        ui.selectable_value(&mut script.function, Function::CustomColumn, "Custom column");
                        ui.selectable_value(&mut script.function, Function::ScanCheckPassive, "Passive scan check");
                        ui.selectable_value(&mut script.function, Function::ScanCheckActive, "Active scan check (per insertion point)");
                        ui.selectable_value(&mut script.function, Function::ScanCheckActivePerRequest, "Active scan check (per request)");
                        ui.selectable_value(&mut script.function, Function::CustomAction, "Custom action");
                    });
                    // A view filter or a custom column is filed under one
                    // table, as in Burp's files; the other functions have
                    // one location each.
                    let locations = script.function.locations();
                    if !locations.contains(&script.location) {
                        script.location = script.function.location();
                    }
                    if locations.len() > 1 {
                        egui::ComboBox::from_id_salt("bambda_location").selected_text(script.location.label()).show_ui(ui, |ui| {
                            for location in locations {
                                ui.selectable_value(&mut script.location, *location, location.label());
                            }
                        });
                        if script.location == webprobe_core::bambda_library::Location::Sitemap && script.source == FILTER {
                            script.source = SITE_MAP_FILTER.into();
                        }
                    }
                });
                ui.label(RichText::new(format!("ID: {}   Location: {}", script.id, script.location.label())).small());
                egui::ScrollArea::both().id_salt("bambda_source").max_height(230.0).show(ui, |ui| {
                    let changed = ui.add(egui::TextEdit::multiline(&mut script.source).code_editor().desired_rows(9).desired_width(f32::INFINITY)).changed();
                    if changed { state.trusted = false; state.confirm_replace = false; }
                });
                let exists = state.scripts.iter().any(|s| s.id == script.id);
                if exists { ui.checkbox(&mut state.confirm_replace, "Replace the saved script with this ID"); }
                let mut reload = false;
                ui.horizontal(|ui| {
                    if ui.add_enabled(!exists || state.confirm_replace, egui::Button::new("Save to library")).clicked() {
                        match store().save(script, state.confirm_replace) {
                            Ok(()) => { state.status = "Saved. No code was executed.".into(); state.confirm_replace = false; reload = true; }
                            Err(e) => state.status = e.to_string(),
                        }
                    }
                    if exists {
                        ui.checkbox(&mut state.confirm_delete, "Confirm delete");
                        if ui.add_enabled(state.confirm_delete, egui::Button::new("Delete saved script")).clicked() {
                            match store().delete(script) {
                                Ok(()) => { state.status = "Deleted the saved script; editor text is unchanged.".into(); state.confirm_delete = false; reload = true; }
                                Err(e) => state.status = e.to_string(),
                            }
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Export file:");
                    crate::file_chooser::path_field(ui, "bambda_export", &mut state.export_path, "New .bambda file path", 370.0, crate::file_chooser::Mode::Save);
                    if ui.button("Export").clicked() {
                        state.status = match script.export(std::path::Path::new(&state.export_path)) { Ok(()) => "Exported with the same ID. No code was executed.".into(), Err(e) => e.to_string() };
                    }
                });
                if reload { state.reload(); }
            } else { ui.label("Create a script, select one from the library, or import a .bambda file to begin."); }
            ui.separator();
            if state.editor.is_some() {
                ui.checkbox(&mut state.trusted, "I trust this Java code to access my files and network");
                let active = state.editor.as_ref().is_some_and(|s| s.function.is_active());
                let label = if active { "Check that it compiles" } else { "Compile and preview recent HTTP history" };
                if ui.add_enabled(state.trusted, egui::Button::new(label)).on_hover_text(if active { "An active check sends requests during a scan, so it cannot be previewed on history. This compiles it and shows the compiler's messages." } else { "Compiles the script and runs it on recent HTTP history." }).clicked() { state.preview(shared.clone(), ui.ctx().clone(), false); }
                if active
                    && ui.add_enabled(state.trusted, egui::Button::new("Test run against the newest HTTP history request")).on_hover_ui(|ui| {
                        ui.label(match test_target(&shared) {
                            Some(e) => format!("Runs the check once on the newest request in scope: {} {}:{}{}. It sends real requests to that host (at most 200) and adds what it raises to the issue list.", e.method, e.host, e.port, e.path),
                            None => "HTTP history has no request in scope to test the check against.".to_string(),
                        });
                    }).clicked()
                { state.preview(shared.clone(), ui.ctx().clone(), true); }
                if state.editor.as_ref().is_some_and(|s| s.function == Function::ScanCheckPassive)
                    && ui.add_enabled(state.trusted, egui::Button::new("Run check on HTTP history and report issues")).on_hover_text("Runs the check on the newest 200 exchanges and adds what it raises to the issue list as \"Bambda generated issue\".").clicked()
                { state.preview(shared.clone(), ui.ctx().clone(), true); }
                // S-03: run this saved check after every scan. The tick is
                // stored against the saved source, so an edit withdraws it.
                if let Some(script) = state.editor.clone().filter(|s| s.function.is_scan_check()) {
                    let saved = state.scripts.contains(&script);
                    let key = egui::Id::unique(("bambda_enabled", script.id.clone(), webprobe_core::bambda_library::fingerprint(&script.source)));
                    let mut on = ui.data_mut(|d| d.get_temp::<bool>(key)).unwrap_or_else(|| {
                        let on = store().is_enabled(&script);
                        ui.data_mut(|d| d.insert_temp(key, on));
                        on
                    });
                    let was = on;
                    let active = script.function.is_active();
                    ui.add_enabled(saved && (state.trusted || was), egui::Checkbox::new(&mut on, if active { "Run this check in every active scan" } else { "Run this check automatically after every scan" }))
                        .on_hover_text(if active { "Loads the check as a scan extension: every active scan runs it, from the desktop and from webprobe-headless. Needs the check saved and the trust box ticked. Editing the check turns this off." } else { "Runs on the items of each scan, from the desktop and from webprobe-headless. Needs the check saved and the trust box ticked. Editing the check turns this off." });
                    if on != was {
                        match store().set_enabled(&script, on) {
                            Ok(()) => {
                                ui.data_mut(|d| d.insert_temp(key, on));
                                state.status = if on { "This check now runs after every scan.".into() } else { "This check no longer runs automatically.".into() };
                                if active {
                                    // Load or unload it now, not at the next start.
                                    webprobe_core::bambda_active::load_enabled_in_background(&shared);
                                    state.status = if on { "This check is being loaded; active scans will run it.".into() } else { "This check is being unloaded.".into() };
                                }
                            }
                            Err(e) => state.status = e.to_string(),
                        }
                    }
                }
            }
        });
        if busy { if ui.button("Cancel preview").clicked() { state.cancelled.store(true, std::sync::atomic::Ordering::Relaxed); } ui.horizontal(|ui| { ui.spinner(); ui.label("Compiling/evaluating in a worker. At most 20 recent exchanges, 5 rows / 1 MiB per batch; 60s compile + 10s per batch."); }); }
        if !state.status.is_empty() { ui.label(&state.status); }
        for error in &state.load_errors { ui.colored_label(crate::theme::bad(), error); }
        if let Some(error) = &state.preview.error { ui.colored_label(crate::theme::bad(), error); ui.label("The last successful preview is unchanged."); }
        if !state.preview.label.is_empty() {
            ui.separator();
            ui.strong(format!("Last successful preview: {} ({} rows, {} oversized/skipped)", state.preview.label, state.preview.rows.len(), state.preview.skipped));
            if state.preview.rows.is_empty() { ui.label("Compilation succeeded. No recent HTTP exchanges were available within the preview cap."); }
            egui::Grid::new("bambda_preview_results").striped(crate::ui_prefs::striped()).show(ui, |ui| {
                ui.strong("ID"); ui.strong("Value / row error"); ui.end_row();
                for row in &state.preview.rows {
                    ui.label(row.id.to_string());
                    let text = row.error.as_ref().map(|e| format!("Error: {e}")).unwrap_or_else(|| row.value.as_ref().map_or_else(|| "(no value)".into(), |v| v.to_string()));
                    let abbreviated: String = text.chars().take(180).collect();
                    ui.label(abbreviated).on_hover_text(text); ui.end_row();
                }
            });
        }
        ui.add_space(8.0);
        ui.label(RichText::new(format!("Library: {}", store().directory().display())).small());
    });
}

/// The request a test run of an active check uses: the newest one in scope,
/// or the newest while no scope is set. The run sends to its host.
fn test_target(shared: &net::Shared) -> Option<Arc<net::HistEntry>> {
    let scope = shared.scope.lock();
    let mut newest = shared.history.newest(Which::All, 1, |e| {
        !scope.narrows() || scope.in_scope_exchange(e.https, e.host(), e.port, e.path())
    });
    newest.pop()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1883: a test run of an active check does not go to a host outside the
    /// scope because its request came last.
    #[test]
    fn a_test_run_takes_the_newest_request_in_scope() {
        let shared = net::Shared::in_memory();
        for (id, host) in [(1, "in.test"), (2, "in.test"), (3, "out.test")] {
            shared.history.push(net::HistEntry {
                id,
                host: host.into(),
                port: 80,
                req_raw: b"GET / HTTP/1.1\r\n\r\n".to_vec().into(),
                ..Default::default()
            });
        }
        let host = |shared: &net::Shared| test_target(shared).map(|e| e.host.to_string());
        assert_eq!(
            host(&shared).as_deref(),
            Some("out.test"),
            "no scope is set"
        );
        // A URL list fills the advanced list, which counts once it is on.
        assert!(shared.scope.lock().turn_advanced_on().is_ok());
        let list = shared.scope.lock().import_url_list("http://in.test/", true);
        assert_eq!(list.added, 1);
        assert_eq!(host(&shared).as_deref(), Some("in.test"));
    }

    #[test]
    fn failed_worker_keeps_the_last_good_snapshot_and_success_clears_diagnostics() {
        let mut preview = Preview::default();
        preview.complete(
            "Good script".into(),
            Ok((
                vec![RowResult {
                    id: 9,
                    value: Some(serde_json::json!("fixture")),
                    error: None,
                }],
                2,
            )),
        );
        preview.complete("Broken script".into(), Err("compile failed".into()));
        assert_eq!(preview.label, "Good script");
        assert_eq!(preview.rows[0].id, 9);
        assert_eq!(preview.rows[0].value, Some(serde_json::json!("fixture")));
        assert_eq!(preview.skipped, 2);
        assert_eq!(preview.error.as_deref(), Some("compile failed"));
        preview.complete("New script".into(), Ok((Vec::new(), 0)));
        assert_eq!(preview.label, "New script");
        assert!(preview.error.is_none());
        assert!(preview.rows.is_empty());
    }
}

#[cfg(test)]
mod library_table_tests {
    use webprobe_core::bambda_library::{Function, Script};

    /// #1008: the New menu offers Burp's script types (#1205 adds Custom
    /// action), and Search narrows the table by name, function or location.
    #[test]
    fn new_offers_burps_types_and_search_filters_rows() {
        assert_eq!(super::NEW_SCRIPTS.len(), 5);
        for (_, f) in super::NEW_SCRIPTS {
            let s = super::new_script(*f);
            assert_eq!(s.function, *f);
            assert_eq!(s.location, s.function.location());
        }
        let scripts = vec![
            Script::new(
                "Errors only".into(),
                Function::ViewFilter,
                "return true;".into(),
            ),
            Script::new(
                "Server header".into(),
                Function::CustomColumn,
                "return \"\";".into(),
            ),
        ];
        assert_eq!(super::library_rows(&scripts, "").len(), 2);
        assert_eq!(super::library_rows(&scripts, "server").len(), 1);
        assert_eq!(
            super::library_rows(
                &scripts,
                super::library_rows(&scripts, "")[0].function.label()
            )
            .len(),
            1
        );
        assert!(super::library_rows(&scripts, "nothing").is_empty());
        assert_eq!(super::modified_label(1_795_000_000), "11:06:40 18 Nov 2026");
    }
}
