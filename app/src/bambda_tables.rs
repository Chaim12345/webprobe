//! R-16: Bambda filters and custom columns applied to the History, Logger and
//! WebSocket tables.
//!
//! A table's filter and column are independent runs. Each one compiles and
//! evaluates the chosen saved script over a bounded snapshot of the table in a
//! worker thread, never on the UI or proxy thread. A failed run keeps the last
//! good result and shows the diagnostic; rows the run did not see stay visible,
//! so a user's script can never hide traffic it was not given.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use eframe::egui::{self, RichText, Ui};

use webprobe_core::bambda::{Cell, Kind, Outcome, Program, Verdict};
use webprobe_core::bambda_library::{Function, Script};
use webprobe_core::bambda_rows::{Snapshot, Stamp};

// 60s, not 15s: a cold JVM + javac start can exceed 15s on a loaded host,
// which made the first compile attempt fail spuriously (#678).
const COMPILE_DEADLINE: Duration = Duration::from_secs(60);
const ROW_DEADLINE: Duration = Duration::from_secs(10);

/// A run publishes a distinct version, so a view can key its row cache on it.
static NEXT_VERSION: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Table {
    History,
    Logger,
    Websocket,
    /// The Target site map: a filter only, over `SiteMapNode`.
    SiteMap,
}

impl Table {
    /// A script is offered where its location says it belongs. Scripts
    /// filed under any of the three exchange tables are offered in all
    /// three, as before the location was a choice; a site map filter and
    /// the others never mix, their scripts see different variables.
    fn offers(self, script: &Script) -> bool {
        (self == Self::SiteMap)
            == (script.location == webprobe_core::bambda_library::Location::Sitemap)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::History => "HTTP history",
            Self::Logger => "Logger",
            Self::Websocket => "WebSockets history",
            Self::SiteMap => "Site map",
        }
    }
}

/// A saved script chosen for one slot, with the source text it will run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub id: String,
    pub name: String,
    pub source: String,
    pub function: Function,
}

impl Choice {
    fn of(script: &Script) -> Self {
        Self {
            id: script.id.clone(),
            name: script.name.clone(),
            source: if script.location == webprobe_core::bambda_library::Location::Sitemap {
                webprobe_core::bambda::site_map_filter_source(&script.source)
            } else {
                script.source.clone()
            },
            function: script.function,
        }
    }

    /// A view filter for `table` from an options file. It is not in the
    /// library.
    pub fn of_options(table: Table, id: &str, name: &str, source: &str) -> Self {
        Self {
            id: id.to_string(),
            name: name.to_string(),
            source: if table == Table::SiteMap {
                webprobe_core::bambda::site_map_filter_source(source)
            } else {
                source.to_string()
            },
            function: Function::ViewFilter,
        }
    }

    /// Whether this is the text of a script in the library. A file can give
    /// another text the id of one.
    fn is_saved(&self, scripts: &[Script]) -> bool {
        let same = |s: &Script| s.id == self.id && Self::of(s).source == self.source;
        scripts.iter().any(same)
    }
}

/// One successful run.
#[derive(Debug)]
pub struct Applied {
    pub label: String,
    pub kind: Kind,
    pub stamp: Stamp,
    /// Rows the script saw.
    pub rows: usize,
    /// Rows left out: too large for a script, or without their messages.
    pub skipped: usize,
    pub row_errors: usize,
    pub version: u64,
    verdicts: HashMap<u64, Verdict>,
    cells: HashMap<u64, Cell>,
}

impl Applied {
    fn from_outcome(kind: Kind, label: String, stamp: Stamp, outcome: Outcome) -> Self {
        Self {
            label,
            kind,
            stamp,
            rows: outcome.verdicts.len().max(outcome.cells.len()),
            skipped: outcome.skipped.len(),
            row_errors: outcome.row_errors,
            version: NEXT_VERSION.fetch_add(1, Ordering::Relaxed),
            verdicts: outcome.verdicts.into_iter().collect(),
            cells: outcome.cells.into_iter().collect(),
        }
    }

    /// Whether the table keeps this row. Rows the run did not evaluate (newer
    /// than the snapshot, older than its window, oversized, or a script error)
    /// are kept: a filter never hides what it did not judge.
    pub fn keeps(&self, id: u64) -> bool {
        !matches!(self.verdicts.get(&id), Some(Verdict::Hide))
    }

    pub fn cell(&self, id: u64) -> Option<&Cell> {
        self.cells.get(&id)
    }

    /// Rows the filter hides.
    pub fn hidden(&self) -> usize {
        self.verdicts
            .values()
            .filter(|v| **v == Verdict::Hide)
            .count()
    }
}

/// What one slot shows under the table: the choice, the last good run, the
/// last diagnostic, and the run in flight.
pub struct Slot {
    pub choice: Option<Choice>,
    applied: Option<Arc<Applied>>,
    /// Last failure. A later success clears it; the previous run stays applied.
    pub error: Option<String>,
    busy: bool,
    pending: Option<mpsc::Receiver<Result<Applied, String>>>,
    cancelled: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Default for Slot {
    fn default() -> Self {
        Self {
            choice: None,
            applied: None,
            error: None,
            busy: false,
            pending: None,
            cancelled: Arc::new(AtomicBool::new(false)),
            worker: None,
        }
    }
}

impl Slot {
    pub fn applied(&self) -> Option<&Arc<Applied>> {
        self.applied.as_ref()
    }

    pub fn busy(&self) -> bool {
        self.busy
    }

    /// Forget the run and stop any worker: the table goes back to unfiltered.
    pub fn reset(&mut self) {
        self.cancel();
        self.applied = None;
        self.error = None;
    }

    /// Stop the run in flight and wait for its worker. Cancellation is checked
    /// every few milliseconds by the evaluator, so this is short.
    fn cancel(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
        self.pending = None;
        self.busy = false;
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }

    fn start(&mut self, table: Table, snapshot: Snapshot, ctx: egui::Context) {
        self.cancel();
        let Some(choice) = self.choice.clone() else {
            return;
        };
        self.cancelled = Arc::new(AtomicBool::new(false));
        let cancelled = self.cancelled.clone();
        let (tx, rx) = mpsc::sync_channel(1);
        self.pending = Some(rx);
        self.busy = true;
        let kind = choice.function.kind();
        let label = choice.name.clone();
        let worker_name = match table {
            Table::History => "bambda-history",
            Table::Logger => "bambda-logger",
            Table::Websocket => "bambda-websocket",
            Table::SiteMap => "bambda-site-map",
        };
        self.worker = Some(webprobe_core::util::spawn_contained(
            worker_name,
            move || {
                let result = run(&choice, &snapshot, cancelled)
                    .map(|outcome| Applied::from_outcome(kind, label, snapshot.stamp, outcome));
                let _ = tx.send(result);
                ctx.request_repaint();
            },
        ));
    }

    fn poll(&mut self) {
        let Some(rx) = self.pending.as_ref() else {
            return;
        };
        let result = match rx.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => Err(
                "The Bambda worker ended without a result. The previous run, if any, is unchanged."
                    .into(),
            ),
        };
        self.busy = false;
        self.pending = None;
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.publish(result);
    }

    /// Apply one finished run: a failure is reported and the last good run is
    /// kept (the same rule as the library preview).
    fn publish(&mut self, result: Result<Applied, String>) {
        match result {
            Ok(applied) => {
                self.applied = Some(Arc::new(applied));
                self.error = None;
            }
            Err(error) => self.error = Some(error),
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Compile and evaluate one saved script over a table snapshot.
fn run(
    choice: &Choice,
    snapshot: &Snapshot,
    cancelled: Arc<AtomicBool>,
) -> Result<Outcome, String> {
    // With no rows too: a syntax error must still be reported.
    let program = compile(choice, cancelled)?;
    program
        .apply(choice.function.kind(), snapshot.rows(), ROW_DEADLINE)
        .map_err(|e| e.to_string())
}

fn compile(choice: &Choice, cancelled: Arc<AtomicBool>) -> Result<Program, String> {
    // The window waits for this worker ([`Slot::cancel`]), so it must not wait
    // for an answer given in the window.
    let java = webprobe_core::jdk::java_or_ask().map_err(|e| e.to_string())?;
    let api = webprobe_core::maven::montoya_jar_fetching().map_err(|e| e.to_string())?;
    Program::compile_cancellable(
        &java,
        &api,
        choice.function.kind(),
        &choice.source,
        COMPILE_DEADLINE,
        cancelled,
    )
    .map_err(|e| e.to_string())
}

/// A table's two slots.
#[derive(Default)]
pub struct TableApply {
    pub filter: Slot,
    pub column: Slot,
}

impl TableApply {
    pub fn poll(&mut self) {
        self.filter.poll();
        self.column.poll();
    }

    /// Combine the existing views' own filtering with the Bambda verdict.
    pub fn keeps(&self, id: u64) -> bool {
        self.filter.applied.as_ref().is_none_or(|a| a.keeps(id))
    }

    /// Changes whenever the filter result changes: row caches key on it.
    pub fn filter_version(&self) -> u64 {
        self.filter.applied.as_ref().map_or(0, |a| a.version)
    }

    pub fn column_version(&self) -> u64 {
        self.column.applied.as_ref().map_or(0, |a| a.version)
    }

    /// Heading of the custom column, while one is applied.
    pub fn column_label(&self) -> Option<&str> {
        self.column.applied.as_ref().map(|a| a.label.as_str())
    }

    pub fn cell(&self, id: u64) -> Option<&Cell> {
        self.column.applied.as_ref().and_then(|a| a.cell(id))
    }

    /// The column run as an owned handle: a view whose closure captures the
    /// whole `App` cannot also hold a borrow of it.
    pub fn column_run(&self) -> Option<Arc<Applied>> {
        self.column.applied.clone()
    }
}

/// Every table's slots. Lives in the Bambda tool's state slot (`App::bambdas`),
/// so wiring the tables needs no new `App` field (ADR 0002).
#[derive(Default)]
pub struct Tables {
    pub history: TableApply,
    pub logger: TableApply,
    pub websocket: TableApply,
    pub site_map: TableApply,
}

impl Tables {
    pub fn of(&mut self, table: Table) -> &mut TableApply {
        match table {
            Table::History => &mut self.history,
            Table::Logger => &mut self.logger,
            Table::Websocket => &mut self.websocket,
            Table::SiteMap => &mut self.site_map,
        }
    }

    /// Forget every applied filter and column. Their verdicts are keyed by
    /// row id, and a project switch gives those ids to other rows: a filter
    /// from the old project would hide rows of the new one.
    pub fn reset_all(&mut self) {
        for table in [
            &mut self.history,
            &mut self.logger,
            &mut self.websocket,
            &mut self.site_map,
        ] {
            table.filter.reset();
            table.column.reset();
        }
    }
}

/// The one-line Bambda control under a table's own filter bar. `snapshot` is
/// called only when the user presses Apply.
pub fn bar(
    ui: &mut Ui,
    table: Table,
    apply: &mut TableApply,
    scripts: &[Script],
    current: Stamp,
    snapshot: impl FnOnce() -> Snapshot,
) {
    apply.poll();
    let mut snapshot = Some(snapshot);
    let mut run = false;
    let mut reset = [false; 2];
    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new(format!("Bambda ({}):", table.label()))
                .size(12.0)
                .color(crate::theme::ink_dim()),
        );
        reset[0] = picker(
            ui,
            ("bambda_filter_pick", table),
            &mut apply.filter.choice,
            scripts,
            Function::ViewFilter,
            "Filter: none",
        );
        // Burp's site map has no custom column.
        if table != Table::SiteMap {
            reset[1] = picker(
                ui,
                ("bambda_column_pick", table),
                &mut apply.column.choice,
                scripts,
                Function::CustomColumn,
                "Column: none",
            );
        }
        // Apply runs it, so it can be read first.
        if let Some(choice) = &apply.filter.choice
            && !choice.is_saved(scripts)
        {
            ui.menu_button("Show script", |ui| {
                egui::ScrollArea::both().max_height(360.0).show(ui, |ui| {
                    let mut text = choice.source.as_str();
                    ui.add(egui::TextEdit::multiline(&mut text).code_editor());
                });
            })
            .response
            .on_hover_text("This filter came with an options file. Read it before you press Apply, which runs it.");
        }
        let chosen = apply.filter.choice.is_some() || apply.column.choice.is_some();
        let busy = apply.filter.busy() || apply.column.busy();
        if ui
            .add_enabled(
                chosen && !busy,
                egui::Button::new(if busy { "Applying\u{2026}" } else { "Apply" }),
            )
            .on_hover_text(
                "Compiles and runs the saved script in a separate JVM. Bambda code can read your files and network.",
            )
            .clicked()
        {
            run = true;
        }
        if busy {
            ui.spinner();
            if ui.button("Cancel").clicked() {
                apply.filter.cancel();
                apply.column.cancel();
            }
        }
        if !scripts
            .iter()
            .any(|s| s.function == Function::ViewFilter)
            || !scripts
                .iter()
                .any(|s| s.function == Function::CustomColumn)
        {
            ui.label(
                RichText::new("Save scripts in Extensions > Bambda library.")
                    .size(12.0)
                    .color(crate::theme::ink_hint()),
            );
        }
    });
    if reset[0] {
        apply.filter.reset();
    }
    if reset[1] {
        apply.column.reset();
    }
    // Only a bar the user pressed Apply in produces a snapshot: a table that
    // merely displays a run never pays for one.
    if run && let Some(make_snapshot) = snapshot.take() {
        let snapshot = make_snapshot();
        let ctx = ui.ctx().clone();
        if apply.filter.choice.is_some() {
            apply.filter.start(table, snapshot.clone(), ctx.clone());
        }
        if apply.column.choice.is_some() {
            apply.column.start(table, snapshot, ctx);
        }
    }
    summary(ui, apply, current);
}

/// A "none / saved scripts of this function" picker. Returns true when the
/// choice changed.
fn picker(
    ui: &mut Ui,
    id: (&'static str, Table),
    choice: &mut Option<Choice>,
    scripts: &[Script],
    function: Function,
    none_text: &str,
) -> bool {
    let mut changed = false;
    let selected = choice
        .as_ref()
        .map_or_else(|| none_text.to_string(), |c| c.name.clone());
    egui::ComboBox::from_id_salt(id)
        .selected_text(selected)
        .width(150.0)
        .show_ui(ui, |ui| {
            if ui.selectable_label(choice.is_none(), none_text).clicked() {
                *choice = None;
                changed = true;
            }
            for script in scripts
                .iter()
                .filter(|s| s.function == function && id.1.offers(s))
            {
                let picked = choice.as_ref().is_some_and(|c| c.id == script.id);
                if ui.selectable_label(picked, &script.name).clicked() {
                    *choice = Some(Choice::of(script));
                    changed = true;
                }
            }
        });
    changed
}

fn summary(ui: &mut Ui, apply: &TableApply, current: Stamp) {
    let mut line = String::new();
    for (slot, noun) in [(&apply.filter, "Filter"), (&apply.column, "Column")] {
        let Some(applied) = slot.applied() else {
            continue;
        };
        if !line.is_empty() {
            line.push_str("   ");
        }
        line.push_str(&webprobe_core::util::plurals(format!(
            "{noun} \"{}\": {} row(s) evaluated",
            applied.label, applied.rows
        )));
        if applied.kind == Kind::Filter {
            line.push_str(&format!(", {} hidden", applied.hidden()));
        }
        if applied.skipped > 0 {
            line.push_str(&format!(", {} skipped", applied.skipped));
        }
        if applied.row_errors > 0 {
            line.push_str(&webprobe_core::util::plurals(format!(
                ", {} row error(s)",
                applied.row_errors
            )));
        }
    }
    if !line.is_empty() {
        ui.label(
            RichText::new(line)
                .size(12.0)
                .color(crate::theme::ink_dim()),
        );
    }
    // Rows that arrived after the run are shown but not filtered silently.
    for slot in [&apply.filter, &apply.column] {
        let Some(applied) = slot.applied() else {
            continue;
        };
        if applied.stamp != current {
            let newer = current.rows.saturating_sub(applied.stamp.rows);
            ui.label(
                RichText::new(webprobe_core::util::plurals(format!(
                    "{newer} row(s) changed since this run; Apply again to include them",
                )))
                .size(12.0)
                .color(crate::theme::ink_hint()),
            );
            break;
        }
    }
    for slot in [&apply.filter, &apply.column] {
        if let Some(error) = &slot.error {
            ui.label(RichText::new(error).size(12.0).color(crate::theme::bad()));
            ui.label(
                RichText::new(
                    "The table below is unchanged: a failed Bambda never replaces a good run.",
                )
                .size(12.0)
                .color(crate::theme::ink_hint()),
            );
        }
    }
}

/// Text for one custom-column cell.
pub fn cell_text(cell: Option<&Cell>) -> String {
    match cell {
        Some(Cell::Text(text)) => text.clone(),
        Some(Cell::Failed(error)) => format!("Error: {error}"),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn applied(kind: Kind, stamp: Stamp, outcome: Outcome) -> Applied {
        Applied::from_outcome(kind, "fixture".into(), stamp, outcome)
    }

    /// A table whose one slot holds a finished run.
    fn run_on(kind: Kind, applied: Applied) -> TableApply {
        assert_eq!(applied.kind, kind);
        let mut slot = Slot::default();
        slot.applied = Some(Arc::new(applied));
        let mut apply = TableApply::default();
        if kind == Kind::Filter {
            apply.filter = slot;
        } else {
            apply.column = slot;
        }
        apply
    }

    fn filter_run(hide: &[u64], failed: &[u64], rows: usize) -> Applied {
        let mut outcome = Outcome::default();
        for id in 0..rows as u64 {
            let verdict = if hide.contains(&id) {
                Verdict::Hide
            } else if failed.contains(&id) {
                Verdict::Failed
            } else {
                Verdict::Pass
            };
            outcome.verdicts.push((id, verdict));
        }
        applied(Kind::Filter, Stamp { rows, last_id: 0 }, outcome)
    }

    /// A script from an options file can have the id of one in the library.
    #[test]
    fn a_script_of_a_file_is_known_by_its_text() {
        let saved = Script {
            id: "one".into(),
            name: "Mine".into(),
            function: Function::ViewFilter,
            location: webprobe_core::bambda_library::Location::ProxyHttpHistory,
            source: "return true;".into(),
        };
        let library = [saved];
        let of = |source| Choice::of_options(Table::History, "one", "Mine", source);
        assert!(of("return true;").is_saved(&library));
        assert!(!of("return readFile();").is_saved(&library));
        assert!(Choice::of(&library[0]).is_saved(&library) && !of("return true;").is_saved(&[]));
    }

    #[test]
    fn a_filter_hides_only_rows_it_judged_and_keeps_errors_visible() {
        let apply = run_on(Kind::Filter, filter_run(&[2, 4], &[3], 6));
        assert!(apply.keeps(0));
        assert!(apply.keeps(1));
        assert!(!apply.keeps(2), "a false verdict hides the row");
        assert!(apply.keeps(3), "a row error stays visible");
        assert!(!apply.keeps(4));
        // A row outside the evaluated window is shown untouched.
        assert!(apply.keeps(99));
        assert_eq!(apply.filter.applied().unwrap().hidden(), 2);
    }

    #[test]
    fn with_no_run_every_row_is_kept() {
        let apply = TableApply::default();
        assert!(apply.keeps(1));
        assert_eq!(apply.filter_version(), 0);
        assert!(apply.column_label().is_none());
        assert!(apply.cell(1).is_none());
    }

    #[test]
    fn a_failed_run_keeps_the_last_good_result_and_shows_the_error() {
        let mut slot = Slot::default();
        slot.applied = Some(Arc::new(filter_run(&[2], &[], 4)));
        let good = slot.applied().unwrap().version;
        slot.publish(Err("javac: cannot find symbol".into()));
        assert!(
            slot.error
                .as_deref()
                .unwrap()
                .contains("cannot find symbol")
        );
        assert_eq!(slot.applied().unwrap().version, good, "the good run stands");
        assert!(!slot.applied().unwrap().keeps(2));

        slot.publish(Ok(filter_run(&[1], &[], 4)));
        assert!(slot.error.is_none());
        assert!(!slot.applied().unwrap().keeps(1));
    }

    #[test]
    fn resetting_a_slot_returns_the_table_to_unfiltered() {
        let mut slot = Slot::default();
        slot.applied = Some(Arc::new(filter_run(&[1], &[], 2)));
        slot.error = Some("stale diagnostic".into());
        slot.reset();
        assert!(slot.applied().is_none());
        assert!(slot.error.is_none());
        assert!(!slot.busy());
    }

    /// A project switch resets every table: a verdict for row 1 of the old
    /// project must not hide row 1 of the new one.
    #[test]
    fn resetting_all_tables_stops_old_verdicts_hiding_new_rows() {
        let mut tables = Tables::default();
        tables.history.filter.applied = Some(Arc::new(filter_run(&[1], &[], 2)));
        tables.websocket.filter.applied = Some(Arc::new(filter_run(&[1], &[], 2)));
        assert!(!tables.history.keeps(1));
        tables.reset_all();
        assert!(tables.history.keeps(1) && tables.websocket.keeps(1));
        assert_eq!(tables.history.filter_version(), 0);
    }

    #[test]
    fn each_publish_gets_a_new_version_for_cache_keys() {
        let a = filter_run(&[], &[], 1);
        let b = filter_run(&[], &[], 1);
        assert_ne!(a.version, b.version);
    }

    #[test]
    fn column_cells_render_values_and_row_errors() {
        let mut outcome = Outcome::default();
        outcome.cells.push((7, Cell::Text("fixture".into())));
        outcome.cells.push((8, Cell::Failed("boom".into())));
        outcome.row_errors = 1;
        let applied = applied(Kind::Column, Stamp::default(), outcome);
        assert_eq!(applied.rows, 2);
        assert_eq!(applied.row_errors, 1);
        let apply = run_on(Kind::Column, applied);
        assert_eq!(apply.column_label(), Some("fixture"));
        assert_eq!(cell_text(apply.cell(7)), "fixture");
        assert_eq!(cell_text(apply.cell(8)), "Error: boom");
        assert_eq!(cell_text(apply.cell(9)), "");
        // A column never filters.
        assert!(apply.keeps(7) && apply.keeps(8));
    }

    /// A site map filter is offered in the site map only, and the scripts
    /// of the exchange tables everywhere else; its source is wrapped so the
    /// script finds `node`.
    #[test]
    fn a_site_map_filter_is_offered_in_the_site_map_only() {
        use webprobe_core::bambda_library::Location;
        let mut site = Script::new(
            "s".into(),
            Function::ViewFilter,
            "return node.url().isEmpty();".into(),
        );
        site.location = Location::Sitemap;
        let mut logger = Script::new("l".into(), Function::ViewFilter, "return true;".into());
        logger.location = Location::Logger;
        assert!(Table::SiteMap.offers(&site) && !Table::SiteMap.offers(&logger));
        for table in [Table::History, Table::Logger, Table::Websocket] {
            assert!(table.offers(&logger) && !table.offers(&site));
        }
        assert!(Choice::of(&site).source.contains("SiteMapNode node"));
        assert_eq!(Choice::of(&logger).source, logger.source);
    }
}
