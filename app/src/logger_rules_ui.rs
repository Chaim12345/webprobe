//! The Logger's filter expression box, its highlight rules and regex
//! columns (NX-14), and the continuous export switch (NX-15).
//!
//! The rules are kept by the engine with the Logger's rows. They are
//! compiled when they change, and each row is evaluated when the table's
//! rows are built; drawing a frame only looks the answers up.

use std::collections::HashMap;
use std::sync::Arc;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::log_expr::{Compiled, HighlightRule, LoggerRules, RegexColumn, RowVerdict};
use webprobe_core::logger_export;

use crate::dialog::WindowExt as _;
use crate::logger::LogEntry;
use crate::sync::Mutex;
use crate::team_ui::HIGHLIGHT_NAMES;
use crate::{App, feedback, net, theme};

/// What tells a row from another that was given the same id by a project
/// loaded later.
type Stamp = (u64, usize, usize, Option<u64>);

/// What a worker says of the rows it was given; it is left there when it has
/// gone through all of them.
type Verdicts = Arc<Mutex<Option<Vec<(u64, Stamp, RowVerdict)>>>>;

#[derive(Default)]
pub(crate) struct RulesUi {
    /// The expression being typed; applied on Enter or when the box is left.
    draft: Option<String>,
    compiled_from: Arc<LoggerRules>,
    compiled: Arc<Compiled>,
    /// What the rules said about each row, so that new traffic evaluates
    /// only its own rows.
    verdicts: HashMap<u64, (Stamp, RowVerdict)>,
    /// Rows whose messages are in the project file, which the UI thread does
    /// not read (DL-6): not shown until a worker has evaluated them.
    waiting: Vec<LogEntry>,
    working: Option<Verdicts>,
    /// Counts the answers of the workers; the rows are built again for each.
    pub(crate) answers: u64,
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
        if !Arc::ptr_eq(&self.compiled_from, rules) {
            self.compiled_from = rules.clone();
            self.compiled = Arc::new(Compiled::new(rules));
            self.verdicts.clear();
            self.waiting.clear();
            // The worker sees that nobody waits for it, and stops.
            self.working = None;
        }
        self.compiled.clone()
    }

    /// Evaluate `row` unless it already was; true when the filter keeps it. One
    /// whose messages are in the project file is left to
    /// [`Self::read_waiting`], and not kept yet.
    pub(crate) fn keeps(&mut self, shared: &net::Shared, row: &LogEntry) -> bool {
        if self.compiled_from.is_empty() {
            return true;
        }
        let stamp = stamp_of(row);
        if let Some((seen, verdict)) = self.verdicts.get(&row.id)
            && *seen == stamp
        {
            return verdict.keep;
        }
        if self.compiled.needs_history() && in_file(shared, row) {
            self.waiting.push(row.clone());
            return false;
        }
        let verdict = net::evaluate_logger_row(shared, &self.compiled, row);
        let keep = verdict.keep;
        self.verdicts.insert(row.id, (stamp, verdict));
        keep
    }

    /// Whether some rows are not evaluated yet.
    pub(crate) fn is_waiting(&self) -> bool {
        self.working.is_some() || !self.waiting.is_empty()
    }

    /// Take the answers of a worker that is done, and have one evaluate the
    /// rows that wait. Called every frame.
    pub(crate) fn read_waiting(&mut self, shared: &Arc<net::Shared>) {
        if let Some(working) = &self.working {
            // Asked first: a worker that ends in between has answered.
            let ended = Arc::weak_count(working) == 0;
            let done = working.lock().take();
            if done.is_none() && !ended {
                return;
            }
            self.working = None;
            // One that ended without an answer failed, which was reported.
            let Some(done) = done else { return };
            self.answers += 1;
            for (id, stamp, verdict) in done {
                self.verdicts.insert(id, (stamp, verdict));
            }
        }
        let known = &self.verdicts;
        (self.waiting).retain(|row| known.get(&row.id).is_none_or(|(s, _)| *s != stamp_of(row)));
        if self.waiting.is_empty() {
            return;
        }
        let rows = std::mem::take(&mut self.waiting);
        let slot = Verdicts::default();
        self.working = Some(slot.clone());
        let slot = Arc::downgrade(&slot);
        let (shared, compiled) = (shared.clone(), self.compiled.clone());
        webprobe_core::util::spawn_contained("logger-rules", move || {
            let mut out = Vec::with_capacity(rows.len());
            for row in &rows {
                if slot.strong_count() == 0 {
                    return;
                }
                let verdict = net::evaluate_logger_row(&shared, &compiled, row);
                out.push((row.id, stamp_of(row), verdict));
            }
            if let Some(slot) = slot.upgrade() {
                *slot.lock() = Some(out);
            }
            shared.wake();
        });
    }

    pub(crate) fn verdict(&self, id: u64) -> Option<&RowVerdict> {
        self.verdicts.get(&id).map(|(_, v)| v)
    }

    /// Forget rows older than the oldest the Logger still holds. The rows are
    /// about to be gone through again, so nothing waits for now.
    pub(crate) fn forget_before(&mut self, oldest: u64) {
        self.waiting.clear();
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

/// Whether reading the row's messages means reading the project file.
fn in_file(shared: &net::Shared, row: &LogEntry) -> bool {
    let Some(item) = row.hist_id.and_then(|id| shared.history.row(id)) else {
        return false;
    };
    let messages = [Some(item.request()), item.response()];
    messages.iter().flatten().any(|body| !body.is_at_hand())
}

fn set_rules(store: &net::LogStore, rules: LoggerRules) {
    let mut state = store.lock();
    if *state.rules != rules {
        state.rules = Arc::new(rules);
    }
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
                .on_hover_text("Reading the messages of the project's items");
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
            (app.log.store.lock().logger).annotate(20, |e| e.note = "n".into());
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
        assert!(texts.contains("/keep?id=4711") && texts.contains("/hidden"));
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
}
