//! The Logger's filter expression box, its highlight rules and regex
//! columns (NX-14), and the continuous export switch (NX-15).
//!
//! The rules are kept by the engine with the Logger's rows. They are
//! compiled when they change, and each row is evaluated once; drawing a
//! frame only looks the answers up.
//!
//! Rules that look at a row's own columns are evaluated when the table's
//! rows are built. Rules that read a header or a body are evaluated by a
//! worker, whatever the number of rows and wherever the messages are, and
//! the rows join the table as their answers come: the window does not wait
//! for the bodies of a whole log (`qa/logger-rules-2026-12-25`).

use std::collections::HashMap;
use std::sync::Arc;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::log_expr::{
    Compiled, Exchange, HighlightRule, LoggerRules, RegexColumn, RowVerdict,
};
use webprobe_core::logger_export;

use crate::dialog::WindowExt as _;
use crate::logger::LogEntry;
use crate::sync::Mutex;
use crate::team_ui::HIGHLIGHT_NAMES;
use crate::{App, feedback, net, theme};

/// What tells a row from another that was given the same id by a project
/// loaded later.
type Stamp = (u64, usize, usize, Option<u64>);

/// What a worker says of the rows it was given, in their order: it adds
/// to this as it goes, and lets go of it when it has gone through all.
type Verdicts = Arc<Mutex<Vec<(u64, Stamp, RowVerdict)>>>;

/// A worker hands over what it has after this many rows,
const PART_ROWS: usize = 1_000;
/// or after this long.
const PART_TIME: std::time::Duration = std::time::Duration::from_millis(50);
/// The table takes in this many answered rows in one frame at most: finding
/// the place of a row in a sorted table looks at some of the others.
const FRAME_ROWS: usize = 1_000;

#[derive(Default)]
pub(crate) struct RulesUi {
    /// The expression being typed; applied on Enter or when the box is left.
    draft: Option<String>,
    compiled_from: Arc<LoggerRules>,
    compiled: Arc<Compiled>,
    /// What the rules said about each row, so that new traffic evaluates
    /// only its own rows.
    verdicts: HashMap<u64, (Stamp, RowVerdict)>,
    /// Rows whose messages the rules read, which the UI thread does not
    /// (DL-6).
    waiting: Vec<LogEntry>,
    /// The rows that wait are in the table already: the filter does not read
    /// messages, only the colour and the extra cells are still to come.
    shown_early: bool,
    working: Option<Verdicts>,
    /// How many rows the worker has not answered for.
    with_worker: usize,
    /// The table was built anew since the worker began: its rows were asked
    /// again, so its answers are only remembered.
    asked_again: bool,
    /// The ids of rows a worker has answered for and the filter keeps, for
    /// the table to take in.
    ready: Vec<u64>,
    window: Option<Window>,
    export_path: String,
    export_bodies: bool,
}

/// The settings window's unapplied edits.
struct Window {
    edit: LoggerRules,
    errors: Vec<String>,
}

impl RulesUi {
    /// `rules` compiled, again only after they changed.
    pub(crate) fn compiled(&mut self, rules: &Arc<LoggerRules>) -> Arc<Compiled> {
        if Arc::ptr_eq(&self.compiled_from, rules) {
            return self.compiled.clone();
        }
        // The same rules set again (an agent, a project that is loaded) leave
        // the table as it is, so the rows that wait must go on waiting.
        let changed = self.compiled_from != *rules;
        self.compiled_from = rules.clone();
        if changed {
            self.compiled = Arc::new(Compiled::new(rules));
            self.verdicts.clear();
            self.waiting.clear();
            self.with_worker = 0;
            self.ready.clear();
            // The worker sees that nobody waits for it, and stops.
            self.working = None;
        }
        self.compiled.clone()
    }

    /// What was said of `row` as it is now.
    fn known(&self, row: &LogEntry) -> Option<&RowVerdict> {
        let (seen, verdict) = self.verdicts.get(&row.id)?;
        (*seen == stamp_of(row)).then_some(verdict)
    }

    /// Evaluate `row` unless it already was; true when the filter keeps it.
    /// When the filter reads its messages it is left to
    /// [`Self::read_waiting`], and not kept yet: it comes with
    /// [`Self::take_ready`]. When only a highlight or a column does, it is
    /// kept, and coloured when a worker has answered.
    pub(crate) fn keeps(&mut self, shared: &net::Shared, row: &LogEntry) -> bool {
        if self.compiled_from.is_empty() {
            return true;
        }
        if let Some(verdict) = self.known(row) {
            return verdict.keep;
        }
        if !self.compiled.needs_history() {
            return self.evaluate_here(shared, row);
        }
        if !self.compiled.filter_needs_history()
            && !(self.compiled).keeps(&Exchange::new(row, row.https, None, None))
        {
            // Hidden: nobody asks for its colour, so its messages stay unread.
            let verdict = RowVerdict::default();
            self.verdicts.insert(row.id, (stamp_of(row), verdict));
            return false;
        }
        self.waiting.push(row.clone());
        self.shown_early
    }

    /// [`Self::keeps`] for a caller that needs the answer now and has seen
    /// that nothing waits ([`Self::is_waiting`]): an export.
    pub(crate) fn keeps_now(&mut self, shared: &net::Shared, row: &LogEntry) -> bool {
        if self.compiled_from.is_empty() {
            return true;
        }
        match self.known(row) {
            Some(verdict) => verdict.keep,
            None => self.evaluate_here(shared, row),
        }
    }

    fn evaluate_here(&mut self, shared: &net::Shared, row: &LogEntry) -> bool {
        let verdict = net::evaluate_logger_row(shared, &self.compiled, row);
        let keep = verdict.keep;
        self.verdicts.insert(row.id, (stamp_of(row), verdict));
        keep
    }

    /// Whether some rows are not evaluated yet, or not in the table.
    pub(crate) fn is_waiting(&self) -> bool {
        self.working.is_some() || !self.waiting.is_empty() || !self.ready.is_empty()
    }

    /// How many rows are with the worker or wait for one.
    pub(crate) fn waiting_rows(&self) -> usize {
        self.waiting.len() + self.with_worker + self.ready.len()
    }

    /// Take what a worker has answered so far, and have one evaluate the
    /// rows that wait. Called every frame.
    pub(crate) fn read_waiting(&mut self, shared: &Arc<net::Shared>) {
        if let Some(working) = &self.working {
            // Asked first: a worker that ends in between has answered.
            let ended = Arc::weak_count(working) == 0;
            let done = std::mem::take(&mut *working.lock());
            self.with_worker = self.with_worker.saturating_sub(done.len());
            for (id, stamp, verdict) in done {
                if verdict.keep && !self.asked_again && !self.shown_early {
                    self.ready.push(id);
                }
                self.verdicts.insert(id, (stamp, verdict));
            }
            if !ended {
                return;
            }
            // One that ended before its last row failed, which was reported.
            self.working = None;
            self.with_worker = 0;
        }
        // A row a worker answered for while it waited again joins the table.
        let mut rows = Vec::new();
        for row in std::mem::take(&mut self.waiting) {
            match self.known(&row).map(|verdict| verdict.keep) {
                Some(true) if !self.shown_early => self.ready.push(row.id),
                Some(_) => {}
                None => rows.push(row),
            }
        }
        if rows.is_empty() {
            return;
        }
        self.with_worker = rows.len();
        self.asked_again = false;
        let slot = Verdicts::default();
        self.working = Some(slot.clone());
        let slot = Arc::downgrade(&slot);
        let (shared, compiled) = (shared.clone(), self.compiled.clone());
        webprobe_core::util::spawn_contained("logger-rules", move || {
            let mut part = Vec::new();
            let mut since = std::time::Instant::now();
            for row in &rows {
                let verdict = net::evaluate_logger_row(&shared, &compiled, row);
                part.push((row.id, stamp_of(row), verdict));
                if part.len() < PART_ROWS && since.elapsed() < PART_TIME {
                    continue;
                }
                // Nobody waits for it after the rules changed.
                let Some(slot) = slot.upgrade() else { return };
                slot.lock().append(&mut part);
                drop(slot);
                shared.wake();
                since = std::time::Instant::now();
            }
            if let Some(slot) = slot.upgrade() {
                slot.lock().append(&mut part);
            }
            shared.wake();
        });
    }

    /// Whether rows wait for [`Self::take_ready`].
    pub(crate) fn has_ready(&self) -> bool {
        !self.ready.is_empty()
    }

    /// The ids of the next rows a worker has answered for, a frame's worth,
    /// which the filter keeps and the Logger still holds.
    pub(crate) fn take_ready(&mut self, oldest: u64) -> Vec<u64> {
        self.ready.retain(|id| *id >= oldest);
        let now = self.ready.len().min(FRAME_ROWS);
        self.ready.drain(..now).collect()
    }

    pub(crate) fn verdict(&self, id: u64) -> Option<&RowVerdict> {
        self.verdicts.get(&id).map(|(_, v)| v)
    }

    /// Forget rows older than the oldest the Logger still holds. The rows are
    /// about to be gone through again, so nothing waits for now, and what a
    /// worker still answers is only remembered. `by_cell`: the table is
    /// sorted by an extra column, so a row has no place before its cells.
    pub(crate) fn forget_before(&mut self, oldest: u64, by_cell: bool) {
        self.waiting.clear();
        self.asked_again = true;
        self.shown_early = !by_cell && !self.compiled.filter_needs_history();
        self.ready.clear();
        self.forget_gone(oldest);
    }

    /// Forget the verdicts of rows older than `oldest`.
    pub(crate) fn forget_gone(&mut self, oldest: u64) {
        self.verdicts.retain(|id, _| *id >= oldest);
    }

    /// The headings of the extra columns, in the order of a verdict's cells.
    pub(crate) fn column_labels(&self) -> Vec<String> {
        self.compiled_from
            .columns
            .iter()
            .map(|c| {
                if c.name.trim().is_empty() {
                    c.field.clone()
                } else {
                    c.name.clone()
                }
            })
            .collect()
    }
}

fn stamp_of(row: &LogEntry) -> Stamp {
    (row.ts, row.req_len, row.resp_len, row.hist_id)
}

fn set_rules(store: &net::LogStore, rules: LoggerRules) {
    let mut state = store.lock();
    if *state.rules != rules {
        state.rules = Arc::new(rules);
    }
}

/// What is said while a worker reads the messages of `rows` rows.
pub(crate) fn waiting_text(rows: usize) -> String {
    webprobe_core::util::plurals(format!(
        "Reading the messages of {rows} row(s) for the filter expression, highlights and columns..."
    ))
}

fn hint(text: &str) -> RichText {
    RichText::new(text).size(12.0).color(theme::ink_dim())
}

/// The expression box under the Logger's filter strip, and the window its
/// button opens.
pub(crate) fn bar(app: &mut App, ui: &mut Ui) {
    let store = app.log.store.clone();
    let rules = store.lock().rules.clone();
    let compiled = app.log.rules_ui.compiled(&rules);
    let state = &mut app.log.rules_ui;
    ui.horizontal(|ui| {
        ui.label(hint("Filter expression"));
        let mut text = state
            .draft
            .clone()
            .unwrap_or_else(|| rules.expression.clone());
        let width = (ui.available_width() - 250.0).max(200.0);
        let edit = ui.add(
            egui::TextEdit::singleline(&mut text)
                .id_salt("logger_expression")
                .hint_text("for example status >= 400 AND response.body contains \"error\"")
                .desired_width(width),
        );
        if edit.changed() {
            state.draft = Some(text);
        }
        if edit.lost_focus()
            && let Some(expression) = state.draft.take()
        {
            let mut new = (*rules).clone();
            new.expression = expression;
            set_rules(&store, new);
        }
        if state.is_waiting() {
            ui.spinner()
                .on_hover_text(waiting_text(state.waiting_rows()));
        }
        if ui.button("Highlights, columns and export").clicked() {
            state.window = Some(Window {
                edit: (*rules).clone(),
                errors: Vec::new(),
            });
            if state.export_path.is_empty() {
                state.export_path = crate::save_dir::default_path("webprobe-logger.jsonl");
            }
        }
    });
    if let Some(error) = compiled.errors.first() {
        ui.label(RichText::new(error).size(12.0).color(theme::bad()));
    }
    ui.add_space(4.0);
    window(app, ui.ctx());
}

fn window(app: &mut App, ctx: &egui::Context) {
    let Some(mut window) = app.log.rules_ui.window.take() else {
        return;
    };
    let store = app.log.store.clone();
    let shared = app.shared.clone();
    let state = &mut app.log.rules_ui;
    let mut open = true;
    crate::dialog::window("Logger highlights, columns and export")
        .default_width(620.0)
        .show_dialog(ctx, &mut open, |ui| {
            highlight_rows(ui, &mut window.edit.highlights);
            ui.separator();
            column_rows(ui, &mut window.edit.columns);
            for error in &window.errors {
                ui.label(RichText::new(error).size(12.0).color(theme::bad()));
            }
            if ui.button("Apply").clicked() {
                // The expression box may have changed since this opened.
                window.edit.expression = store.lock().rules.expression.clone();
                let rules_only = LoggerRules {
                    expression: String::new(),
                    ..window.edit.clone()
                };
                window.errors = Compiled::new(&rules_only).errors;
                if window.errors.is_empty() {
                    set_rules(&store, window.edit.clone());
                }
            }
            ui.separator();
            export_rows(ui, &shared, state);
        });
    if open {
        app.log.rules_ui.window = Some(window);
    }
}

fn highlight_rows(ui: &mut Ui, rules: &mut Vec<HighlightRule>) {
    ui.label(RichText::new("Highlight rules").strong());
    ui.label(hint(
        "The first rule that is true colours the row. A colour set by hand wins.",
    ));
    let mut up = None;
    let mut remove = None;
    for (i, rule) in rules.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            let name = HIGHLIGHT_NAMES
                .get(usize::from(rule.colour))
                .copied()
                .unwrap_or("Gray");
            egui::ComboBox::from_id_salt(("logger_rule_colour", i))
                .selected_text(name)
                .width(80.0)
                .show_ui(ui, |ui| {
                    for (k, name) in HIGHLIGHT_NAMES.iter().enumerate() {
                        ui.selectable_value(&mut rule.colour, k as u8, *name);
                    }
                });
            ui.add(
                egui::TextEdit::singleline(&mut rule.expression)
                    .hint_text("expression")
                    .desired_width(380.0),
            );
            if ui.add_enabled(i > 0, egui::Button::new("Up")).clicked() {
                up = Some(i);
            }
            if ui.button("Remove").clicked() {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = up {
        rules.swap(i - 1, i);
    }
    if let Some(i) = remove {
        rules.remove(i);
    }
    if ui.button("Add rule").clicked() {
        rules.push(HighlightRule::default());
    }
}

fn column_rows(ui: &mut Ui, columns: &mut Vec<RegexColumn>) {
    ui.label(RichText::new("Extra columns").strong());
    ui.label(hint(
        "A column shows the first group of its regex, taken from the field.",
    ));
    let mut remove = None;
    for (i, column) in columns.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            for (value, text, width) in [
                (&mut column.name, "name", 110.0),
                (&mut column.field, "field, for example response.body", 200.0),
                (&mut column.pattern, "regex", 200.0),
            ] {
                ui.add(
                    egui::TextEdit::singleline(value)
                        .hint_text(text)
                        .desired_width(width),
                );
            }
            if ui.button("Remove").clicked() {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = remove {
        columns.remove(i);
    }
    if ui.button("Add column").clicked() {
        columns.push(RegexColumn::default());
    }
}

fn export_rows(ui: &mut Ui, shared: &Arc<net::Shared>, state: &mut RulesUi) {
    ui.label(RichText::new("Continuous export").strong());
    ui.label(hint(
        "New rows are appended as they arrive: .csv for CSV, .jsonl for JSON Lines.",
    ));
    let status = logger_export::status(shared);
    ui.add_enabled_ui(!status.on, |ui| {
        crate::file_chooser::path_field(
            ui,
            "logger_continuous_export",
            &mut state.export_path,
            "webprobe-logger.jsonl",
            450.0,
            crate::file_chooser::Mode::Save,
        );
        ui.checkbox(&mut state.export_bodies, "Include requests and responses");
    });
    let mut on = status.on;
    if ui
        .checkbox(&mut on, "Export new rows to this file")
        .changed()
    {
        if on {
            let path = state.export_path.trim();
            match logger_export::start(shared, path, state.export_bodies) {
                Ok(()) => crate::save_dir::remember(path),
                Err(e) => feedback::toast(feedback::Level::Error, format!("Export failed: {e}")),
            }
        } else {
            logger_export::stop(shared);
        }
    }
    if let Some(error) = &status.error {
        ui.label(RichText::new(error).size(12.0).color(theme::bad()));
    } else if !status.path.is_empty() {
        ui.label(hint(&webprobe_core::util::plurals(format!(
            "{} row(s) written to {}",
            status.written, status.path
        ))));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app_with_rows() -> App {
        let app = App::new(net::Shared::in_memory());
        {
            let mut store = app.log.store.lock();
            for (method, path) in [("GET", "/keep?id=4711"), ("POST", "/hidden")] {
                store.logger.push(crate::logger::LogEntry {
                    tool: "Repeater".into(),
                    method: method.into(),
                    host: "h.test".into(),
                    port: 80,
                    path: path.into(),
                    status: "200".into(),
                    ..Default::default()
                });
            }
        }
        app
    }

    /// The text painted by a few frames of the Logger tab.
    fn painted(app: &mut App) -> String {
        let ctx = egui::Context::default();
        let mut texts = String::new();
        for _ in 0..4 {
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1600.0, 900.0),
                )),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| crate::ui::logger_view(app, ui));
            });
            texts.clear();
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape {
                    texts.push_str(t.galley.text());
                    texts.push('\n');
                }
            }
            out.drop_without_applying_deltas();
        }
        texts
    }

    #[test]
    fn the_table_shows_the_rows_the_expression_keeps_with_their_regex_column() {
        let mut app = app_with_rows();
        set_rules(
            &app.log.store,
            LoggerRules {
                expression: "method == \"GET\"".into(),
                highlights: vec![HighlightRule {
                    expression: "status == 200".into(),
                    colour: 4,
                }],
                columns: vec![RegexColumn {
                    name: "Order".into(),
                    field: "path".into(),
                    pattern: "id=(\\d+)".into(),
                }],
            },
        );
        let texts = painted(&mut app);
        assert!(texts.lines().any(|l| l == "/keep"), "{texts}");
        assert!(texts.lines().any(|l| l == "id=4711"), "{texts}");
        assert!(!texts.contains("/hidden"), "{texts}");
        assert!(texts.lines().any(|l| l == "Order"), "{texts}");
        assert!(texts.lines().any(|l| l == "4711"), "{texts}");
        assert_eq!(app.log.rules_ui.verdict(1).and_then(|v| v.colour), Some(4));
    }

    /// #1877: new rows are added to the table, whatever its order, and only a
    /// change of a row makes it anew.
    #[test]
    fn new_rows_join_the_table_and_gone_ones_leave_it() {
        for (col, ascending) in [(usize::MAX, false), (5, true), (5, false), (10, true)] {
            let mut app = App::new(net::Shared::in_memory());
            let rules = LoggerRules {
                expression: "status == 200".into(),
                columns: vec![RegexColumn {
                    name: "Order".into(),
                    field: "path".into(),
                    pattern: "id=(\\d+)".into(),
                }],
                ..Default::default()
            };
            set_rules(&app.log.store, rules);
            app.log.store.lock().logger.cap = 12;
            (app.log.table.sort_col, app.log.table.sort_asc) = (col, ascending);
            let push = |app: &App, n: u64| {
                let entry = LogEntry {
                    status: if n.is_multiple_of(4) { "404" } else { "200" }.into(),
                    path: format!("/a?id={}", n * 7 % 5),
                    ..Default::default()
                };
                app.log.store.lock().logger.push(entry);
            };
            push(&app, 1);
            painted(&mut app);
            let built = app.log.rows_cache.rebuilds();
            for n in 2..=20 {
                push(&app, n);
                if n % 3 == 0 {
                    painted(&mut app);
                }
            }
            painted(&mut app);
            assert_eq!(app.log.rows_cache.rebuilds(), built, "column {col}");
            let grown = app.log.rows_cache.to_vec();
            assert_eq!(grown.len(), 9, "of the 12 rows kept");
            // A row with a new note: all of them are gone through again.
            (app.log.store.lock().logger).annotate(20, |m| m.note = "n".into());
            painted(&mut app);
            assert_eq!(app.log.rows_cache.rebuilds(), built + 1);
            assert_eq!(app.log.rows_cache.to_vec(), grown, "column {col}");
        }
    }

    #[test]
    fn a_broken_expression_is_explained_and_hides_nothing() {
        let mut app = app_with_rows();
        set_rules(
            &app.log.store,
            LoggerRules {
                expression: "status >".into(),
                ..Default::default()
            },
        );
        let texts = painted(&mut app);
        assert!(texts.contains("at character 9"), "{texts}");
        assert!(texts.contains("/keep") && texts.contains("/hidden"));
    }

    #[test]
    fn the_rules_are_saved_in_the_project_and_come_back() {
        let mut app = app_with_rows();
        let rules = LoggerRules {
            expression: "status >= 400".into(),
            highlights: vec![HighlightRule {
                expression: "method == \"POST\"".into(),
                colour: 0,
            }],
            ..Default::default()
        };
        set_rules(&app.log.store, rules.clone());
        let data = crate::project_io::project_snapshot(&mut app);
        assert_eq!(data.logger_filter.rules, rules);
        let mut fresh = App::new(net::Shared::in_memory());
        crate::project_io::apply_project(&mut fresh, &data, true);
        assert_eq!(*fresh.log.store.lock().rules, rules);
    }
    /// Tool rows whose response says who they are for.
    fn rows_with_messages(app: &App, count: u64) {
        let mut store = app.log.store.lock();
        store.logger.cap = 100_000;
        for n in 1..=count {
            let role = if n % 10 == 0 { "admin" } else { "user" };
            let body = format!("{{\"id\":{n},\"role\":\"{role}\"}}");
            store.logger.push(crate::logger::LogEntry {
                tool: "Repeater".into(),
                method: "GET".into(),
                host: "h.test".into(),
                port: 80,
                path: format!("/item/{n}"),
                status: "200".into(),
                request: Some(
                    format!("GET /item/{n} HTTP/1.1\r\nHost: h.test\r\n\r\n")
                        .into_bytes()
                        .into(),
                ),
                response: Some(
                    format!("HTTP/1.1 200 OK\r\nX-Role: {role}\r\n\r\n{body}")
                        .into_bytes()
                        .into(),
                ),
                ..Default::default()
            });
        }
    }

    fn all_rows(app: &App) -> Vec<LogEntry> {
        let mut store = app.log.store.lock();
        let items = store.items(&app.shared.history);
        store.logger.rows(.., &items).collect()
    }

    /// Call `read_waiting` until no worker is at it; the ids that came.
    fn settle(app: &mut App) -> Vec<u64> {
        let mut came = Vec::new();
        let began = std::time::Instant::now();
        loop {
            app.log.rules_ui.read_waiting(&app.shared);
            came.extend(app.log.rules_ui.take_ready(0));
            if !app.log.rules_ui.is_waiting() {
                return came;
            }
            assert!(began.elapsed().as_secs() < 30, "the worker never ended");
            std::thread::yield_now();
        }
    }

    fn body_rules() -> Arc<LoggerRules> {
        Arc::new(LoggerRules {
            expression: "response.body contains \"admin\"".into(),
            columns: vec![RegexColumn {
                name: "Role".into(),
                field: "response.header.x-role".into(),
                pattern: "(\\w+)".into(),
            }],
            ..Default::default()
        })
    }

    /// Rules that read messages are not evaluated where the window is drawn:
    /// a row waits for a worker, and comes when it has answered.
    #[test]
    fn rules_that_read_messages_are_left_to_a_worker() {
        let mut app = App::new(net::Shared::in_memory());
        rows_with_messages(&app, 2_500);
        let rows = all_rows(&app);
        let ui = &mut app.log.rules_ui;
        ui.compiled(&body_rules());
        // Nothing is read here, whatever the answer will be.
        assert!(rows.iter().all(|row| !ui.keeps(&app.shared, row)));
        assert!(rows.iter().all(|row| ui.verdict(row.id).is_none()));
        assert_eq!((ui.waiting_rows(), ui.is_waiting()), (2_500, true));

        let mut came = settle(&mut app);
        came.sort_unstable();
        let admins: Vec<u64> = (1..=250).map(|n| n * 10).collect();
        assert_eq!(
            came, admins,
            "each kept row once, more than one part of the worker's"
        );
        let ui = &mut app.log.rules_ui;
        assert_eq!(ui.waiting_rows(), 0);
        assert_eq!(
            ui.verdict(10).map(|v| v.cells.clone()),
            Some(vec!["admin".to_string()])
        );
        assert_eq!(ui.verdict(11).map(|v| v.keep), Some(false));
        // Asked again, the answers are known.
        assert!(ui.keeps(&app.shared, &rows[9]) && !ui.keeps(&app.shared, &rows[10]));
        assert!(!ui.is_waiting());

        // Rules over the row's own columns are answered at once.
        let own = Arc::new(LoggerRules {
            expression: "path matches /item\\/\\d*0$/".into(),
            ..Default::default()
        });
        ui.compiled(&own);
        let kept = rows.iter().filter(|row| ui.keeps(&app.shared, row)).count();
        assert_eq!((kept, ui.is_waiting(), ui.has_ready()), (250, false, false));
    }

    /// The table is built anew while a worker is at its rows (the text
    /// filter changed): every row is asked again, none is lost and none
    /// comes twice.
    #[test]
    fn rows_asked_again_while_a_worker_has_them_come_once() {
        let mut app = App::new(net::Shared::in_memory());
        rows_with_messages(&app, 3_000);
        let rows = all_rows(&app);
        app.log.rules_ui.compiled(&body_rules());
        for row in &rows {
            app.log.rules_ui.keeps(&app.shared, row);
        }
        // The worker starts; the rows are gone through again at once.
        app.log.rules_ui.read_waiting(&app.shared);
        app.log.rules_ui.forget_before(0, false);
        let mut kept: Vec<u64> = Vec::new();
        for row in &rows {
            if app.log.rules_ui.keeps(&app.shared, row) {
                kept.push(row.id);
            }
        }
        kept.extend(settle(&mut app));
        kept.sort_unstable();
        let admins: Vec<u64> = (1..=300).map(|n| n * 10).collect();
        assert_eq!(kept, admins);

        // New rules end the worker's part in it: nothing of the old comes.
        for row in &rows {
            app.log.rules_ui.keeps(&app.shared, row);
        }
        app.log.rules_ui.forget_before(0, false);
        app.log.rules_ui.read_waiting(&app.shared);
        app.log.rules_ui.compiled(&Arc::new(LoggerRules::default()));
        assert!(!app.log.rules_ui.is_waiting() && !app.log.rules_ui.has_ready());
        assert!(
            rows.iter()
                .all(|row| app.log.rules_ui.keeps(&app.shared, row))
        );
    }

    /// In the table: rows the body filter keeps come without the window
    /// waiting, in the table's order, and new traffic joins them.
    #[test]
    fn the_table_takes_in_the_rows_a_worker_answers_for() {
        let mut app = App::new(net::Shared::in_memory());
        rows_with_messages(&app, 1_200);
        app.log.store.lock().rules = body_rules();
        let began = std::time::Instant::now();
        let mut texts = painted(&mut app);
        while app.log.rules_ui.is_waiting() || app.log.rows_cache.len() < 120 {
            assert!(began.elapsed().as_secs() < 30, "{texts}");
            texts = painted(&mut app);
        }
        // Newest first, as the table is sorted, though they came in parts.
        let ids: Vec<u64> = app.log.rows_cache.iter().copied().collect();
        let newest_first: Vec<u64> = (1..=120).rev().map(|n| n * 10).collect();
        assert_eq!(ids, newest_first);
        assert!(
            texts.contains("/item/1200") && texts.contains("admin"),
            "{texts}"
        );

        rows_with_messages(&app, 20);
        let began = std::time::Instant::now();
        while app.log.rules_ui.is_waiting() || app.log.rows_cache.len() < 122 {
            assert!(began.elapsed().as_secs() < 30);
            painted(&mut app);
        }
        let ids: Vec<u64> = app.log.rows_cache.iter().copied().collect();
        assert_eq!(ids[..3], [1220, 1210, 1200]);
        assert_eq!(ids.len(), 122);
    }
    /// Rules set again with the same content (an agent sends its expression
    /// twice) do not build the table anew: the rows that wait still come.
    #[test]
    fn the_same_rules_set_again_lose_no_row() {
        let mut app = App::new(net::Shared::in_memory());
        rows_with_messages(&app, 2_500);
        app.log.store.lock().rules = body_rules();
        painted(&mut app);
        assert!(app.log.rules_ui.is_waiting());
        let began = std::time::Instant::now();
        while app.log.rules_ui.is_waiting() {
            assert!(began.elapsed().as_secs() < 30);
            app.log.store.lock().rules = body_rules();
            painted(&mut app);
        }
        assert_eq!(app.log.rows_cache.len(), 250);
        let cells = |app: &App, id| app.log.rules_ui.verdict(id).map(|v| v.cells.clone());
        assert_eq!(cells(&app, 10), Some(vec!["admin".to_string()]));
        app.log.store.lock().rules = body_rules();
        painted(&mut app);
        assert_eq!(cells(&app, 10), Some(vec!["admin".to_string()]));
    }

    /// Only a highlight and a column read messages: the rows the filter
    /// keeps are in the table at once and get their colour later, and the
    /// messages of the ones it hides are not read. Sorted by the column, a
    /// row has no place before its cell is known, and waits.
    #[test]
    fn rows_are_shown_before_their_colour_and_cells_are_known() {
        let mut app = App::new(net::Shared::in_memory());
        rows_with_messages(&app, 100);
        let rows = all_rows(&app);
        let rules = Arc::new(LoggerRules {
            expression: "path matches /[05]$/".into(),
            highlights: vec![HighlightRule {
                expression: "response.body contains \"admin\"".into(),
                colour: 3,
            }],
            columns: body_rules().columns.clone(),
        });
        let ui = &mut app.log.rules_ui;
        ui.compiled(&rules);
        ui.forget_before(0, false);
        let kept = rows.iter().filter(|row| ui.keeps(&app.shared, row)).count();
        assert_eq!((kept, ui.waiting_rows()), (20, 20));
        assert!(ui.verdict(10).is_none());
        assert_eq!(settle(&mut app), [0u64; 0], "they are in the table already");
        let ui = &mut app.log.rules_ui;
        assert_eq!(ui.verdict(10).and_then(|v| v.colour), Some(3));
        assert_eq!(
            ui.verdict(5).map(|v| (v.colour, v.cells.clone())),
            Some((None, vec!["user".into()]))
        );

        // The rules again after others, in a table sorted by the column.
        ui.compiled(&body_rules());
        ui.compiled(&rules);
        ui.forget_before(0, true);
        assert!(!rows.iter().any(|row| ui.keeps(&app.shared, row)));
        assert_eq!(settle(&mut app).len(), 20);
    }

    /// Not a test of behaviour: prints how long the window's frames take
    /// when a rule that reads bodies is set on a Logger of 100,000 rows. Run
    /// with `cargo test --release -p webprobe --bin webprobe logger_rules_frames -- --ignored --nocapture`.
    #[test]
    #[ignore = "a timing report, run by hand"]
    fn logger_rules_frames_on_100_000_rows() {
        const ROWS: u64 = 100_000;
        let mut app = App::new(net::Shared::in_memory());
        {
            let mut store = app.log.store.lock();
            store.logger.cap = ROWS as usize;
            store.logger.memory_limit = usize::MAX;
            let filler = "\"note\":\"lorem ipsum dolor sit amet\",".repeat(55);
            for n in 1..=ROWS {
                let role = if n % 1000 == 0 { "admin" } else { "user" };
                let body = format!("{{\"id\":{n},{filler}\"role\":\"{role}\"}}");
                store.logger.push(crate::logger::LogEntry {
                    tool: "Repeater".into(),
                    method: "GET".into(),
                    host: "h.test".into(),
                    port: 80,
                    path: format!("/item/{n}"),
                    status: "200".into(),
                    request: Some(
                        format!("GET /item/{n} HTTP/1.1\r\nHost: h.test\r\n\r\n")
                            .into_bytes()
                            .into(),
                    ),
                    response: Some(
                        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{body}")
                            .into_bytes()
                            .into(),
                    ),
                    ..Default::default()
                });
            }
        }
        let ctx = egui::Context::default();
        let frame = |app: &mut App| {
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1600.0, 900.0),
                )),
                ..Default::default()
            };
            let began = std::time::Instant::now();
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| crate::ui::logger_view(app, ui));
            });
            out.drop_without_applying_deltas();
            began.elapsed()
        };
        let first = frame(&mut app);
        let steady = (0..20).map(|_| frame(&mut app)).max().unwrap();
        println!("no rules: first frame {first:.1?}, then at most {steady:.1?}");
        let unsorted = app.log.table.sort_col;
        for (expression, sort) in [
            ("status >= 400 OR path matches /item\\/\\d+000$/", unsorted),
            ("response.body contains \"admin\"", unsorted),
            (
                "response.body matches /\"role\":\"(admin|root)\"/",
                unsorted,
            ),
            // These keep every row.
            ("response.body contains \"lorem\"", unsorted),
            ("response.body contains \"ipsum\"", 3),
        ] {
            app.log.table.sort_col = sort;
            app.log.store.lock().rules = Default::default();
            frame(&mut app);
            app.log.store.lock().rules = Arc::new(LoggerRules {
                expression: expression.into(),
                ..Default::default()
            });
            let began = std::time::Instant::now();
            let mut frames = vec![frame(&mut app)];
            while app.log.rules_ui.is_waiting() {
                frames.push(frame(&mut app));
            }
            let all = began.elapsed();
            frames.push(frame(&mut app));
            println!(
                "{expression}, sorted by {sort}: {} rows kept after {all:.1?}; first frame {:.1?}, longest frame {:.1?}, {} frames",
                app.log.rows_cache.len(),
                frames[0],
                frames.iter().max().unwrap(),
                frames.len()
            );
        }
    }
}
