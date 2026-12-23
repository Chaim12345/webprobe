//! The Runner view (docs/specs/API-CLIENT-plan.md, phases 4 and 5): a
//! collection or folder run in order with its results in a table, and from
//! the same selection a scan, the authorization matrix and fuzzing one
//! variable. Everything that sends runs on a worker thread.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Duration;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::api_client::{self as engine, Prepared, RunOptions, RunReport, RunRow};
use webprobe_core::collection_security::{self as security, FuzzTarget, IdentitySpec, Source};
use webprobe_core::{authz, net, tasks};

use crate::file_chooser::{self, SaveChoice};
use crate::{feedback, msgpane, table, theme};

use super::{ApiView, Command, Target};

const ROW: f32 = 20.0;
const DATA: &str = "api_run_data";
const JUNIT: &str = "api_run_junit";
const JSON: &str = "api_run_json";
/// The largest data file read.
const DATA_CAP: usize = 16 << 20;

/// What the pickers offer, derived when the collections or the chosen one
/// change.
#[derive(Default)]
struct Lists {
    /// The revision and collection these were made from.
    made: Option<(Option<u64>, String)>,
    /// (id, name).
    collections: Vec<(String, String)>,
    folders: Vec<String>,
    /// (id, name, variables it refers to).
    requests: Vec<(String, String, Vec<String>)>,
}

/// One result as the table shows it.
struct Line {
    index: usize,
    iteration: String,
    name: String,
    status: String,
    time: String,
    passed: String,
    failed: String,
    bad: bool,
    row: Arc<RunRow>,
}

impl Line {
    fn new(index: usize, row: &Arc<RunRow>) -> Line {
        let status = if row.skipped.is_some() {
            "Not sent".to_string()
        } else if row.error.is_some() {
            "Error".to_string()
        } else {
            row.status.to_string()
        };
        Line {
            index,
            iteration: row.iteration.to_string(),
            name: format!("{} {}", row.method, row.name),
            status,
            time: row.time_ms.to_string(),
            passed: row.passed().to_string(),
            failed: row.failed_tests().to_string(),
            bad: row.failed(),
            row: row.clone(),
        }
    }
}

/// The Runner's state.
#[derive(Default)]
pub struct RunnerView {
    /// Shown instead of the request builder.
    pub open: bool,
    /// The chosen collection's id, and folder path ("" for all of it).
    pub collection: String,
    pub folder: String,
    iterations: String,
    delay: String,
    bail: bool,
    /// Hosts the scripts may also send to, as typed.
    script_hosts: String,
    /// The data file's name and rows.
    data: Option<(String, Vec<engine::DataRow>)>,
    lists: Lists,
    seen_run: Option<u64>,
    lines: Vec<Line>,
    summary: String,
    table: table::TableState,
    selected: Option<usize>,
    panes: [msgpane::PaneState; 2],
    /// Environments taken as identities of the matrix.
    identities: BTreeSet<String>,
    include_state_changing: bool,
    pub fuzz_request: String,
    fuzz_variable: String,
    fuzz_payloads: String,
    /// Open the fuzzing section on the next frame.
    pub reveal_fuzz: bool,
    /// The tree asked for a scan; [`poll`] starts it.
    pub scan_wanted: bool,
    /// The request being marked for Intruder.
    fuzzing: Option<Receiver<(FuzzTarget, String)>>,
    /// A scan or matrix is being prepared.
    preparing: Arc<AtomicBool>,
}

impl RunnerView {
    /// Show this collection, or folder of it.
    pub fn choose(&mut self, collection: &str, folder: &str) {
        self.open = true;
        self.collection = collection.to_string();
        self.folder = folder.to_string();
        self.fuzz_request.clear();
    }

    #[cfg(test)]
    pub(crate) fn line_count(&self) -> usize {
        self.lines.len()
    }

    /// Catch up with the run. Rows are only ever added to one run, so only
    /// the new ones are made.
    fn sync_results(&mut self, shared: &net::Shared) {
        let revision = engine::run_revision(shared);
        if self.seen_run == Some(revision) {
            return;
        }
        self.seen_run = Some(revision);
        let report = engine::last_run(shared);
        let same = self.lines.len() <= report.rows.len()
            && self
                .lines
                .first()
                .zip(report.rows.first())
                .is_some_and(|(line, row)| Arc::ptr_eq(&line.row, row));
        if !same {
            self.lines.clear();
            self.selected = None;
        }
        let have = self.lines.len();
        self.lines.extend(
            report
                .rows
                .iter()
                .enumerate()
                .skip(have)
                .map(|(i, r)| Line::new(i, r)),
        );
        self.summary = summary(&report);
    }

    fn sync_lists(&mut self, shared: &net::Shared, revision: Option<u64>) {
        let made = (revision, self.collection.clone());
        if self.lists.made.as_ref() == Some(&made) {
            return;
        }
        let section = engine::current(shared);
        if !section.collections.iter().any(|c| c.id == self.collection) {
            self.collection = section
                .collections
                .first()
                .map(|c| c.id.clone())
                .unwrap_or_default();
            self.folder.clear();
        }
        self.lists.collections = section
            .collections
            .iter()
            .map(|c| (c.id.clone(), c.name.clone()))
            .collect();
        self.lists.folders.clear();
        self.lists.requests.clear();
        if let Some(c) = section.collections.iter().find(|c| c.id == self.collection) {
            for s in engine::all_requests(c) {
                let mut path = String::new();
                for f in &s.folders {
                    if !path.is_empty() {
                        path.push('/');
                    }
                    path.push_str(&f.name);
                    if !self.lists.folders.contains(&path) {
                        self.lists.folders.push(path.clone());
                    }
                }
                let text = serde_json::to_string(s.request).unwrap_or_default();
                let auth = serde_json::to_string(&s.auth(c)).unwrap_or_default();
                let variables = engine::variable_names(&format!("{text}{auth}"));
                self.lists
                    .requests
                    .push((s.request.id.clone(), s.name.clone(), variables));
            }
        }
        self.lists.made = Some((revision, self.collection.clone()));
    }
}

fn summary(report: &RunReport) -> String {
    if report.collection.is_empty() {
        return String::new();
    }
    let t = report.totals();
    let mut out = webprobe_core::util::plurals(format!(
        "{}: {} request(s), {} without a response, {} not sent; tests: {} passed, {} failed, {} not run",
        report.collection, t.requests, t.errors, t.skipped, t.passed, t.failed, t.not_run
    ));
    if let Some(why) = &report.stopped {
        out.push_str(". ");
        out.push_str(why);
    }
    out
}

/// The source the pickers name, under the active environment.
fn source(view: &ApiView, shared: &net::Shared) -> Option<Source> {
    let folder = Some(view.runner.folder.as_str()).filter(|f| !f.is_empty());
    match Source::of(
        &engine::current(shared),
        &view.runner.collection,
        folder,
        None,
    ) {
        Ok(source) => Some(source),
        Err(e) => {
            feedback::toast(feedback::Level::Error, e.to_string());
            None
        }
    }
}

fn number(text: &str, what: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() {
        return Some(0);
    }
    let out = text.parse().ok();
    if out.is_none() {
        feedback::toast(feedback::Level::Warn, format!("{what} takes a number"));
    }
    out
}

/// Run the chosen collection on a worker thread.
pub fn start_run(view: &mut ApiView, shared: &Arc<net::Shared>) {
    let Some(source) = source(view, shared) else {
        return;
    };
    let runner = &view.runner;
    let (Some(iterations), Some(delay)) = (
        number(&runner.iterations, "Iterations"),
        number(&runner.delay, "Delay"),
    ) else {
        return;
    };
    let job = engine::Job {
        collection: source.collection,
        environment: source.environment,
        folder: source.folder,
        options: RunOptions {
            iterations: usize::try_from(iterations).unwrap_or(usize::MAX),
            delay: Duration::from_millis(delay),
            bail: runner.bail,
            data: runner
                .data
                .as_ref()
                .map(|(_, rows)| rows.clone())
                .unwrap_or_default(),
            script_time: None,
            script_hosts: runner
                .script_hosts
                .split([',', ' '])
                .filter(|h| !h.is_empty())
                .map(str::to_string)
                .collect(),
        },
        allowed_files: view.allowed_files.clone(),
    };
    let shared = shared.clone();
    webprobe_core::util::spawn_contained("collection-run", move || {
        let gate = |p: &Prepared| engine::scope_refusal(&shared, p);
        if let Err(e) = engine::run_collection(&shared, &job, &gate, &|| false) {
            feedback::toast(feedback::Level::Error, e.to_string());
        }
        shared.wake();
    });
}

/// Claim the one slot for preparing a scan or a matrix.
fn claim(view: &ApiView) -> Option<Arc<AtomicBool>> {
    let flag = view.runner.preparing.clone();
    if flag.swap(true, Ordering::SeqCst) {
        feedback::toast(
            feedback::Level::Warn,
            "A scan or matrix is still being prepared",
        );
        return None;
    }
    Some(flag)
}

/// Queue a scan of the chosen collection or folder.
pub fn start_scan(view: &mut ApiView, shared: &Arc<net::Shared>) {
    let Some(source) = source(view, shared) else {
        return;
    };
    let Some(flag) = claim(view) else { return };
    let shared = shared.clone();
    webprobe_core::util::spawn_contained("collection-scan", move || {
        match security::prepare_scan(&shared, &source, &|_| true, &|| false) {
            Ok(set) => {
                for line in &set.log {
                    shared.log(line);
                }
                let count = set.entries.len();
                tasks::enqueue(
                    &shared,
                    source.collection.name.clone(),
                    tasks::TaskKind::Audit(set.entries),
                );
                feedback::toast(
                    feedback::Level::Success,
                    webprobe_core::util::plurals(format!("Scan queued: {count} request(s)")),
                );
            }
            Err(e) => feedback::toast(feedback::Level::Error, format!("Not scanned: {e}")),
        }
        flag.store(false, Ordering::SeqCst);
        shared.wake();
    });
}

/// Run the authorization matrix over the chosen collection, the ticked
/// environments as identities, in the order listed.
fn start_matrix(view: &mut ApiView, shared: &Arc<net::Shared>) {
    let Some(source) = source(view, shared) else {
        return;
    };
    let specs: Vec<IdentitySpec> = view
        .environments
        .iter()
        .filter(|(id, _)| view.runner.identities.contains(id))
        .map(|(id, _)| IdentitySpec {
            name: String::new(),
            from: security::IdentityFrom::Environment {
                environment: id.clone(),
            },
        })
        .collect();
    let include = view.runner.include_state_changing;
    let Some(flag) = claim(view) else { return };
    let shared = shared.clone();
    webprobe_core::util::spawn_contained("collection-matrix", move || {
        let done =
            security::prepare_matrix(&shared, &source, &specs, include, &|_| true, &|| false)
                .and_then(|input| {
                    for line in &input.log {
                        shared.log(line);
                    }
                    let count = input.items.len();
                    let options = authz::RunOptions {
                        include_state_changing: include,
                        max_requests: 0,
                    };
                    authz::start(&shared, input.items, options)?;
                    engine::mark(
                        &shared,
                        &source.collection.id,
                        &input.replayed,
                        engine::Reached::Matrix,
                    );
                    Ok(count)
                });
        match done {
            Ok(count) => feedback::toast(
                feedback::Level::Success,
                webprobe_core::util::plurals(format!(
                    "Authorization matrix started on {count} request(s): see Target, Authorization"
                )),
            ),
            Err(e) => feedback::toast(feedback::Level::Error, format!("Matrix not run: {e}")),
        }
        flag.store(false, Ordering::SeqCst);
        shared.wake();
    });
}

/// Mark the variable for Intruder on a worker (signing in may send).
fn start_fuzz(view: &mut ApiView, shared: &Arc<net::Shared>) {
    let Some(source) = source(view, shared) else {
        return;
    };
    let runner = &mut view.runner;
    let (request, variable, payloads) = (
        runner.fuzz_request.clone(),
        runner.fuzz_variable.clone(),
        runner.fuzz_payloads.clone(),
    );
    if payloads.trim().is_empty() {
        feedback::toast(feedback::Level::Warn, "Enter the payloads, one per line");
        return;
    }
    let (tx, rx) = channel();
    runner.fuzzing = Some(rx);
    let shared = shared.clone();
    webprobe_core::util::spawn_contained("collection-fuzz", move || {
        match security::fuzz_template(&shared, &source, &request, &variable, &|_| true) {
            // Nobody listens once the tab has asked for another.
            Ok(target) => {
                let _ = tx.send((target, payloads));
            }
            Err(e) => feedback::toast(feedback::Level::Error, e.to_string()),
        }
        shared.wake();
    });
}

/// Hand a marked request to Intruder once the worker has made it.
fn poll_fuzz(view: &mut ApiView, ctx: &egui::Context) {
    let Some(rx) = &view.runner.fuzzing else {
        return;
    };
    match rx.try_recv() {
        Ok((target, payloads)) => {
            view.runner.fuzzing = None;
            view.commands.push(Command {
                target: Target::Fuzz,
                request: Prepared {
                    https: target.https,
                    host: target.host,
                    port: target.port,
                    raw: target.template.into_bytes(),
                    missing: Vec::new(),
                    ..Prepared::default()
                },
                payloads,
            });
        }
        Err(TryRecvError::Empty) => ctx.request_repaint_after(Duration::from_millis(100)),
        Err(TryRecvError::Disconnected) => view.runner.fuzzing = None,
    }
}

fn pickers(view: &mut ApiView, shared: &net::Shared, ui: &mut Ui) {
    ui.horizontal_wrapped(|ui| {
        let runner = &mut view.runner;
        let shown = runner
            .lists
            .collections
            .iter()
            .find(|(id, _)| *id == runner.collection)
            .map_or("No collection", |(_, name)| name.as_str());
        let mut pick = None;
        ui.label("Collection");
        egui::ComboBox::from_id_salt("api_run_collection")
            .selected_text(shown)
            .width(180.0)
            .show_ui(ui, |ui| {
                for (id, name) in &runner.lists.collections {
                    if ui
                        .selectable_label(*id == runner.collection, name.as_str())
                        .clicked()
                    {
                        pick = Some(id.clone());
                    }
                }
            });
        if let Some(id) = pick {
            runner.choose(&id, "");
        }
        ui.label("Folder");
        let mut pick = None;
        let shown = if runner.folder.is_empty() {
            "All requests"
        } else {
            runner.folder.as_str()
        };
        egui::ComboBox::from_id_salt("api_run_folder")
            .selected_text(shown)
            .width(160.0)
            .show_ui(ui, |ui| {
                if ui
                    .selectable_label(runner.folder.is_empty(), "All requests")
                    .clicked()
                {
                    pick = Some(String::new());
                }
                for path in &runner.lists.folders {
                    if ui
                        .selectable_label(*path == runner.folder, path.as_str())
                        .clicked()
                    {
                        pick = Some(path.clone());
                    }
                }
            });
        if let Some(path) = pick {
            runner.folder = path;
        }
        super::builder::environment_selector(view, shared, ui);
    });
}

fn settings(view: &mut ApiView, ui: &mut Ui) {
    ui.horizontal_wrapped(|ui| {
        let runner = &mut view.runner;
        ui.label("Iterations");
        ui.add(
            egui::TextEdit::singleline(&mut runner.iterations)
                .hint_text("1")
                .desired_width(48.0),
        );
        ui.label("Delay (ms)");
        ui.add(
            egui::TextEdit::singleline(&mut runner.delay)
                .hint_text("0")
                .desired_width(56.0),
        );
        ui.checkbox(&mut runner.bail, "Stop on first failure");
        ui.label("Script hosts");
        ui.add(
            egui::TextEdit::singleline(&mut runner.script_hosts)
                .hint_text("auth.example.com")
                .desired_width(140.0),
        )
        .on_hover_text(
            "Hosts pm.sendRequest may send to beside the collection's own, separated by commas. With a target scope, the scope decides instead.",
        );
        if ui
            .button("Data file")
            .on_hover_text("CSV with a header line, or a JSON array of objects")
            .clicked()
        {
            file_chooser::open_save(ui.ctx(), DATA, crate::save_dir::default_dir(), "");
        }
        let mut clear = false;
        if let Some((name, rows)) = &runner.data {
            ui.label(webprobe_core::util::plurals(format!(
                "{name}: {} row(s)",
                rows.len()
            )));
            clear = ui.button("Clear data").clicked();
        }
        if clear {
            runner.data = None;
        }
    });
}

fn actions(view: &mut ApiView, shared: &Arc<net::Shared>, ui: &mut Ui) {
    let going = engine::run_is_going(shared);
    let has = !view.runner.collection.is_empty();
    ui.horizontal_wrapped(|ui| {
        if ui
            .add_enabled(has && !going, egui::Button::new("Run"))
            .clicked()
        {
            start_run(view, shared);
        }
        if ui.add_enabled(going, egui::Button::new("Stop")).clicked() {
            engine::stop_run(shared);
        }
        if ui.add_enabled(has, egui::Button::new("Scan")).clicked() {
            start_scan(view, shared);
        }
        let results = !view.runner.lines.is_empty();
        if ui
            .add_enabled(results, egui::Button::new("Export JUnit"))
            .clicked()
        {
            let dir = crate::save_dir::default_dir();
            file_chooser::open_save(ui.ctx(), JUNIT, dir, "collection-run.xml");
        }
        if ui
            .add_enabled(results, egui::Button::new("Export JSON"))
            .clicked()
        {
            let dir = crate::save_dir::default_dir();
            file_chooser::open_save(ui.ctx(), JSON, dir, "collection-run.json");
        }
    });
    if going {
        ui.ctx().request_repaint_after(Duration::from_millis(200));
    }
}

fn matrix_options(view: &mut ApiView, shared: &Arc<net::Shared>, ui: &mut Ui) {
    egui::CollapsingHeader::new("Authorization matrix").show(ui, |ui| {
        ui.label(
            RichText::new(
                "Each request is sent as every ticked environment (highest privilege first) and with no credential.",
            )
            .color(theme::ink_dim()),
        );
        ui.horizontal_wrapped(|ui| {
            for (id, name) in &view.environments {
                let mut on = view.runner.identities.contains(id);
                if ui.checkbox(&mut on, name.as_str()).changed() {
                    if on {
                        view.runner.identities.insert(id.clone());
                    } else {
                        view.runner.identities.remove(id);
                    }
                }
            }
        });
        ui.checkbox(
            &mut view.runner.include_state_changing,
            "Also send state-changing requests",
        );
        let has = !view.runner.collection.is_empty();
        if ui.add_enabled(has, egui::Button::new("Run matrix")).clicked() {
            start_matrix(view, shared);
        }
    });
}

fn fuzz_options(view: &mut ApiView, shared: &Arc<net::Shared>, ui: &mut Ui) {
    let open = std::mem::take(&mut view.runner.reveal_fuzz).then_some(true);
    egui::CollapsingHeader::new("Fuzz a variable")
        .open(open)
        .show(ui, |ui| {
            let runner = &mut view.runner;
            let chosen = runner
                .lists
                .requests
                .iter()
                .position(|(id, ..)| *id == runner.fuzz_request);
            let mut pick = None;
            ui.horizontal_wrapped(|ui| {
                ui.label("Request");
                let shown =
                    chosen.map_or("Choose a request", |i| runner.lists.requests[i].1.as_str());
                egui::ComboBox::from_id_salt("api_fuzz_request")
                    .selected_text(shown)
                    .width(220.0)
                    .show_ui(ui, |ui| {
                        for (i, (id, name, _)) in runner.lists.requests.iter().enumerate() {
                            if ui
                                .selectable_label(*id == runner.fuzz_request, name.as_str())
                                .clicked()
                            {
                                pick = Some(i);
                            }
                        }
                    });
                ui.label("Variable");
                let variables = chosen.map(|i| runner.lists.requests[i].2.as_slice());
                egui::ComboBox::from_id_salt("api_fuzz_variable")
                    .selected_text(runner.fuzz_variable.as_str())
                    .width(140.0)
                    .show_ui(ui, |ui| {
                        for name in variables.into_iter().flatten() {
                            if ui
                                .selectable_label(*name == runner.fuzz_variable, name.as_str())
                                .clicked()
                            {
                                runner.fuzz_variable.clone_from(name);
                            }
                        }
                    });
            });
            if let Some(i) = pick {
                runner.fuzz_request.clone_from(&runner.lists.requests[i].0);
                runner.fuzz_variable.clear();
            }
            ui.add(
                egui::TextEdit::multiline(&mut runner.fuzz_payloads)
                    .hint_text("Payloads, one per line")
                    .desired_rows(3)
                    .desired_width(360.0),
            );
            let ready = chosen.is_some() && !runner.fuzz_variable.is_empty();
            if ui
                .add_enabled(ready, egui::Button::new("Send to Intruder"))
                .clicked()
            {
                start_fuzz(view, shared);
            }
        });
}

fn columns(width: f32) -> [table::Column; 6] {
    let fixed = 44.0 + 70.0 + 70.0 + 56.0 + 52.0;
    [
        table::Column::right("#", 44.0),
        table::Column::new("Request", (width - fixed - 40.0).max(160.0)),
        table::Column::right("Status", 70.0),
        table::Column::right("Time (ms)", 70.0),
        table::Column::right("Passed", 56.0),
        table::Column::right("Failed", 52.0),
    ]
}

fn results(view: &mut ApiView, ui: &mut Ui, height: f32) {
    let runner = &mut view.runner;
    let columns = columns(ui.available_width());
    let mut clicked = None;
    let selected = runner.selected;
    let widths: Vec<f32> = (0..columns.len())
        .map(|i| runner.table.width_of(&columns, i))
        .collect();
    let shown: Vec<usize> = runner.table.visible_indices(&columns);
    table::table_body_with_empty(
        ui,
        "api_run_results",
        &columns,
        &runner.lines,
        &mut runner.table,
        ROW,
        height,
        &mut |line: &Line, ui: &mut Ui| {
            let rect = ui.max_rect();
            if selected == Some(line.index) {
                ui.painter().rect_filled(rect, 0.0, theme::selection_bg());
            }
            for &i in &shown {
                let text = match i {
                    0 => &line.iteration,
                    1 => &line.name,
                    2 => &line.status,
                    3 => &line.time,
                    4 => &line.passed,
                    _ => &line.failed,
                };
                let color = (line.bad && matches!(i, 2 | 5)).then(theme::bad);
                table::cell_w(ui, &columns[i], widths[i], text.as_str(), color, ROW);
                ui.add_space(table::DIVIDER);
            }
            let hit = ui.interact(
                rect,
                egui::Id::unique(("api_run_row", line.index)),
                egui::Sense::click(),
            );
            if hit.clicked() {
                clicked = Some(line.index);
            }
        },
        &mut |ui| {
            ui.add_space(8.0);
            ui.label(RichText::new("No results yet.").color(theme::ink_dim()));
        },
    );
    if clicked.is_some() {
        runner.selected = clicked;
    }
}

/// What the scripts of a result printed.
fn console(ui: &mut Ui, index: usize, lines: &[String]) {
    egui::CollapsingHeader::new(format!("Console ({})", lines.len()))
        .id_salt(("api_run_console", index))
        .show(ui, |ui| {
            let height = ui.text_style_height(&egui::TextStyle::Monospace);
            egui::ScrollArea::both().max_height(140.0).show_rows(
                ui,
                height,
                lines.len(),
                |ui, shown| {
                    for line in &lines[shown] {
                        // One row each, however the script broke its text.
                        let line = line.replace('\n', " ");
                        ui.add(egui::Label::new(RichText::new(line).monospace()).extend());
                    }
                },
            );
        });
}

/// The chosen result's tests and messages.
fn exchange(view: &mut ApiView, ui: &mut Ui) {
    let runner = &mut view.runner;
    let Some(index) = runner.selected else {
        ui.label(RichText::new("Choose a result to see its exchange.").color(theme::ink_dim()));
        return;
    };
    let Some(row) = runner.lines.get(index).map(|l| l.row.clone()) else {
        return;
    };
    if let Some(why) = row.error.as_ref().or(row.skipped.as_ref()) {
        ui.label(RichText::new(why.as_str()).color(theme::bad()));
    }
    for test in &row.tests {
        use webprobe_core::api_workbench::TestOutcome;
        let (word, why, color) = match &test.outcome {
            TestOutcome::Passed => ("PASS", "", theme::good()),
            TestOutcome::Failed(why) => ("FAIL", why.as_str(), theme::bad()),
            TestOutcome::NotRun(why) => ("NOT RUN", why.as_str(), theme::warn()),
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new(word).strong().color(color));
            ui.label(test.name.as_str());
            ui.label(RichText::new(why).color(theme::ink_dim()));
        });
    }
    for note in &row.notes {
        ui.label(RichText::new(note.as_str()).color(theme::warn()));
    }
    if !row.console.is_empty() {
        console(ui, index, &row.console);
    }
    let height = ui.available_height();
    let [request, response] = &mut runner.panes;
    ui.columns(2, |cols| {
        for (col, pane, title, bytes, is_response) in [
            (0, request, "Request", &row.request, false),
            (1, response, "Response", &row.response, true),
        ] {
            pane.stable = Some((index, bytes.len()));
            msgpane::message_pane(
                &mut cols[col],
                &format!("api_run_{title}_{index}"),
                title,
                Some(bytes),
                pane,
                is_response,
                height,
            );
        }
    });
}

fn files(view: &mut ApiView, shared: &net::Shared, ctx: &egui::Context) {
    if let SaveChoice::Picked(path) = file_chooser::show_open(ctx, DATA) {
        let read = webprobe_core::util::read_text_file_capped(&path, DATA_CAP)
            .map_err(|e| e.to_string())
            .and_then(|text| engine::parse_data(&text).map_err(|e| e.to_string()));
        match read {
            Ok(rows) => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                view.runner.data = Some((name, rows));
            }
            Err(e) => feedback::toast(feedback::Level::Error, e),
        }
    }
    for (id, junit) in [(JUNIT, true), (JSON, false)] {
        let SaveChoice::Picked(path) = file_chooser::show_save(ctx, id) else {
            continue;
        };
        let report = engine::last_run(shared);
        let text = if junit {
            report.to_junit()
        } else {
            serde_json::to_string_pretty(&report.to_json()).unwrap_or_default()
        };
        match std::fs::write(&path, text) {
            Ok(()) => {
                crate::save_dir::remember(&path);
                feedback::toast(
                    feedback::Level::Success,
                    format!("Results exported to {}", path.display()),
                );
            }
            Err(e) => feedback::toast(feedback::Level::Error, format!("Export failed: {e}")),
        }
    }
}

pub fn show(view: &mut ApiView, shared: &Arc<net::Shared>, ui: &mut Ui) {
    let revision = view.seen;
    view.runner.sync_lists(shared, revision);
    view.runner.sync_results(shared);
    pickers(view, shared, ui);
    settings(view, ui);
    actions(view, shared, ui);
    matrix_options(view, shared, ui);
    fuzz_options(view, shared, ui);
    ui.separator();
    if !view.runner.summary.is_empty() {
        ui.label(view.runner.summary.as_str());
    }
    let height = (ui.available_height() * 0.45 - ROW).max(60.0);
    results(view, ui, height);
    ui.separator();
    exchange(view, ui);
}

/// What must happen whether or not the Runner is in front.
pub fn poll(view: &mut ApiView, shared: &Arc<net::Shared>, ctx: &egui::Context) {
    if std::mem::take(&mut view.runner.scan_wanted) {
        start_scan(view, shared);
    }
    poll_fuzz(view, ctx);
    files(view, shared, ctx);
}
