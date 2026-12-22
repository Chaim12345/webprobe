//! Intruder > High-rate attack (ledger NX-18 and NX-19): the tab's request and
//! payloads over a few reused connections, with pipelining, gates or a script.
//!
//! An attack type says where payloads go; this says how requests are sent, and
//! works with each of the four types. So it is a window beside "Start attack"
//! and not a fifth type. The limits shown here are only what the engine is
//! asked for: it refuses anything above its own.
//!
//! The view knows nothing of the app around it: what needs the tab's request or
//! Repeater comes back as a [`Command`], which the Intruder tab carries out.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use eframe::egui::{self, RichText, Ui};
use webprobe_core::fast_send::{
    self, Limits, MAX_CONNECTIONS, MAX_GATE, MAX_PIPELINE, MAX_RATE, MAX_REQUESTS, Options, Plan,
    Row, Run, State, Status, script,
};
use webprobe_core::intruder::{self, AttackType, OrderStep, SetSpec};
use webprobe_core::intruder_run::PayloadEncoding;
use webprobe_core::net::Shared;

use crate::dialog::WindowExt as _;
use crate::{msgpane, table, theme};

pub(crate) const OPEN_LABEL: &str = "High-rate attack ...";
pub(crate) const START_LABEL: &str = "Start high-rate attack";
const ROW_HEIGHT: f32 = 19.0;

/// The settings as typed.
struct Form {
    connections: usize,
    pipeline: usize,
    /// Requests a gate holds, 0 for none.
    gate: usize,
    repeat: usize,
    rate: usize,
    total: usize,
    learn: usize,
    use_script: bool,
    script: String,
}

impl Default for Form {
    fn default() -> Self {
        let options = Options::default();
        Form {
            connections: options.connections,
            pipeline: options.pipeline,
            gate: options.gate,
            repeat: 1,
            rate: options.limits.rate() as usize,
            total: options.limits.total(),
            learn: options.learn,
            use_script: false,
            script: String::new(),
        }
    }
}

/// The table's rows and their order, kept between frames.
#[derive(Default)]
struct Results {
    /// The run the rows are of.
    run: Option<Arc<Run>>,
    rows: Vec<Arc<Row>>,
    /// Indices into `rows`, filtered and sorted.
    order: Vec<usize>,
    /// What `order` was made for: rows, column, ascending.
    key: (usize, usize, bool),
    only_different: bool,
    dirty: bool,
    at: Option<Instant>,
}

pub struct FastSendView {
    pub open: bool,
    form: Form,
    error: String,
    /// The payloads are being made and the run started on a worker thread.
    starting: Option<Receiver<Result<(), String>>>,
    results: Results,
    only_different: bool,
    columns: Vec<table::Column>,
    table: table::TableState,
    /// The selected row's number.
    sel: Option<usize>,
    req_pane: msgpane::PaneState,
    resp_pane: msgpane::PaneState,
}

impl Default for FastSendView {
    fn default() -> Self {
        FastSendView {
            open: false,
            form: Form::default(),
            error: String::new(),
            starting: None,
            results: Results::default(),
            only_different: false,
            columns: vec![
                table::Column::right("#", 60.0),
                table::Column::new("Payload", 220.0),
                table::Column::right("Status code", 90.0),
                table::Column::right("Length", 80.0),
                table::Column::right("Time (ms)", 80.0),
                table::Column::new("Differs", 70.0),
                table::Column::right("Gate", 60.0),
                table::Column::right("Connection", 90.0),
                table::Column::new("Note", 320.0),
            ],
            table: table::TableState::sorted(),
            sel: None,
            req_pane: msgpane::PaneState::default(),
            resp_pane: msgpane::PaneState::default(),
        }
    }
}

impl Results {
    /// Take the run's new rows and bring the order up to date. A sorted table
    /// that is filling up is sorted twice a second, not at every frame.
    fn refresh(&mut self, run: &Arc<Run>, sort: (usize, bool), only_different: bool) -> bool {
        let another = self.run.as_ref().is_none_or(|r| !Arc::ptr_eq(r, run));
        if another || self.only_different != only_different {
            *self = Results {
                run: Some(run.clone()),
                rows: if another {
                    Vec::new()
                } else {
                    std::mem::take(&mut self.rows)
                },
                key: (usize::MAX, usize::MAX, false),
                only_different,
                ..Results::default()
            };
        }
        if run.row_count() > self.rows.len() {
            self.rows.extend(run.rows_from(self.rows.len()));
        }
        let key = (self.rows.len(), sort.0, sort.1);
        let recent = self
            .at
            .is_some_and(|t| t.elapsed() < Duration::from_millis(500));
        let rows = &self.rows;
        let shown = |i: &usize| !only_different || rows[*i].different;
        match intruder::order_step(self.key, key, recent, self.dirty) {
            OrderStep::Keep => {}
            OrderStep::Append(range) => {
                self.order.extend(range.filter(shown));
                self.dirty = true;
            }
            OrderStep::Rebuild => {
                self.order = (0..rows.len()).filter(shown).collect();
                sort_order(&mut self.order, rows, sort);
                self.dirty = false;
                self.at = Some(Instant::now());
            }
        }
        self.key = key;
        another
    }
}

fn sort_order(order: &mut [usize], rows: &[Arc<Row>], (column, ascending): (usize, bool)) {
    let number = |i: &usize| rows[*i].number;
    order.sort_by_key(number);
    // Stable, so rows that are equal in the column stay in number order.
    match column {
        1 => order.sort_by(|a, b| rows[*a].payload.cmp(&rows[*b].payload)),
        2 => order.sort_by_key(|i| rows[*i].status),
        3 => order.sort_by_key(|i| rows[*i].length),
        4 => order.sort_by_key(|i| rows[*i].ms),
        5 => order.sort_by_key(|i| rows[*i].different),
        6 => order.sort_by_key(|i| rows[*i].gate),
        7 => order.sort_by_key(|i| rows[*i].connection),
        8 => order.sort_by(|a, b| rows[*a].note.cmp(&rows[*b].note)),
        // By number; without a sort, in the order they were queued.
        _ => {}
    }
    if column != usize::MAX && !ascending {
        order.reverse();
    }
}

fn row_cells(row: &Row) -> Vec<(usize, String, Option<egui::Color32>)> {
    let number = |n: usize| if n == 0 { String::new() } else { n.to_string() };
    vec![
        (0, row.number.to_string(), None),
        (1, row.payload.clone(), None),
        (2, number(usize::from(row.status)), None),
        (3, row.length.to_string(), None),
        (4, row.ms.to_string(), None),
        (
            5,
            if row.different { "Yes" } else { "" }.to_string(),
            row.different.then(theme::warn),
        ),
        (6, number(row.gate as usize), None),
        (7, number(row.connection), None),
        (8, row.note.clone(), None),
    ]
}

/// The button beside "Start attack".
pub(crate) fn open_button(ui: &mut Ui, view: &mut FastSendView) {
    if ui
        .button(OPEN_LABEL)
        .on_hover_text(
            "Send this request with its payloads over reused connections, pipelined or through a gate, or from a script",
        )
        .clicked()
    {
        view.open = true;
    }
}

/// What the Intruder tab has to do.
pub(crate) enum Command {
    /// Call [`start`] with the tab's request and payloads.
    Start,
    /// Send a row's request to Repeater, with the run's target.
    Repeater(Arc<Row>, (String, u16, bool)),
}

/// The window, while it is open.
pub(crate) fn window(
    view: &mut FastSendView,
    shared: &Shared,
    ctx: &egui::Context,
) -> Option<Command> {
    if !view.open {
        return None;
    }
    poll(view);
    let run = fast_send::current(shared);
    if let Some(run) = &run {
        let sort = (view.table.sort_col, view.table.sort_asc);
        if view.results.refresh(run, sort, view.only_different) {
            view.sel = None;
            view.req_pane = msgpane::PaneState::default();
            view.resp_pane = msgpane::PaneState::default();
        }
        if view.results.dirty {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
    }
    let mut open = true;
    let mut act = None;
    let screen = ctx.content_rect();
    crate::dialog::panel("High-rate attack")
        .id(egui::Id::unique("fast_send_window"))
        .default_size(egui::vec2(
            980.0f32.min(screen.width() - 40.0),
            680.0f32.min(screen.height() - 100.0),
        ))
        .default_pos(egui::pos2(screen.left() + 40.0, screen.top() + 90.0))
        .constrain_to(egui::Rect::from_min_max(
            egui::pos2(screen.left(), screen.top() + 66.0),
            screen.max,
        ))
        .show_panel(ctx, &mut open, |ui| {
            let status = run.as_ref().map(|r| r.status());
            let busy = view.starting.is_some() || run.as_ref().is_some_and(|r| r.is_running());
            ui.add_enabled_ui(!busy, |ui| settings(ui, &mut view.form));
            ui.add_space(theme::SPACE_XS);
            act = buttons(ui, view, run.as_deref(), status.as_ref(), busy);
            if !view.error.is_empty() {
                ui.label(RichText::new(&view.error).size(12.0).color(theme::bad()));
            }
            if let (Some(run), Some(status)) = (&run, &status) {
                ui.label(
                    RichText::new(status_text(status))
                        .size(12.0)
                        .color(theme::ink_dim()),
                );
                ui.separator();
                act = results(ui, view, run).or(act.take());
            }
        });
    view.open = open;
    act
}

/// See whether the worker thread has started the run.
fn poll(view: &mut FastSendView) {
    let Some(rx) = &view.starting else {
        return;
    };
    match rx.try_recv() {
        Ok(done) => view.error = done.err().unwrap_or_default(),
        Err(TryRecvError::Empty) => return,
        Err(TryRecvError::Disconnected) => view.error = "The attack could not be prepared".into(),
    }
    view.starting = None;
}

fn number(
    ui: &mut Ui,
    label: &str,
    hint: &str,
    value: &mut usize,
    range: std::ops::RangeInclusive<usize>,
) {
    ui.label(RichText::new(label).size(12.5).color(theme::ink()))
        .on_hover_text(hint);
    ui.add(egui::DragValue::new(value).range(range))
        .on_hover_text(hint);
}

fn settings(ui: &mut Ui, form: &mut Form) {
    egui::Grid::new("fast_send_settings")
        .num_columns(6)
        .spacing([12.0, 6.0])
        .show(ui, |ui| {
            number(
                ui,
                "Requests per second:",
                "The most sent in any one second",
                &mut form.rate,
                1..=MAX_RATE as usize,
            );
            number(
                ui,
                "Maximum requests:",
                "The most sent in the whole attack",
                &mut form.total,
                1..=MAX_REQUESTS,
            );
            number(
                ui,
                "Connections:",
                "Connections kept open side by side",
                &mut form.connections,
                1..=MAX_CONNECTIONS,
            );
            ui.end_row();
            number(
                ui,
                "Pipelined requests:",
                "Requests written on a connection before its answers are read; streams opened together over HTTP/2",
                &mut form.pipeline,
                1..=MAX_PIPELINE,
            );
            number(
                ui,
                "Baseline answers:",
                "How many answers the usual answer is learned from; 0 for none",
                &mut form.learn,
                0..=10,
            );
            ui.end_row();
            ui.add_enabled_ui(!form.use_script, |ui| {
                number(
                    ui,
                    "Requests in a gate:",
                    "Hold back the end of this many requests and release them together; 0 for no gate",
                    &mut form.gate,
                    0..=MAX_GATE,
                );
            });
            ui.label("");
            ui.add_enabled_ui(!form.use_script, |ui| {
                number(
                    ui,
                    "Send each payload:",
                    "How many times each payload is sent in a row",
                    &mut form.repeat,
                    1..=MAX_REQUESTS,
                );
                ui.label(if form.repeat == 1 { "time" } else { "times" });
            });
            ui.end_row();
        });
    ui.checkbox(&mut form.use_script, "Use a script")
        .on_hover_text(
            "A WebAssembly text module queues the requests and is called with each answer. It has no file or network access, and the limits above hold for it",
        );
    if !form.use_script {
        return;
    }
    ui.horizontal(|ui| {
        ui.label(RichText::new("Example:").size(12.5).color(theme::ink()));
        egui::ComboBox::from_id_salt("fast_send_example")
            .selected_text("Choose ...")
            .width(260.0)
            .show_ui(ui, |ui| {
                for example in script::examples() {
                    if ui.selectable_label(false, example.label).clicked() {
                        form.script = example.source.to_string();
                    }
                }
            });
        ui.label(
            RichText::new("The first payload set is the script's word list.")
                .size(12.0)
                .color(theme::ink_faint()),
        );
    });
    egui::ScrollArea::vertical()
        .id_salt("fast_send_script")
        .max_height(160.0)
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut form.script)
                    .code_editor()
                    .desired_rows(8)
                    .desired_width(f32::INFINITY),
            );
        });
}

fn buttons(
    ui: &mut Ui,
    view: &mut FastSendView,
    run: Option<&Run>,
    status: Option<&Status>,
    busy: bool,
) -> Option<Command> {
    let mut act = None;
    ui.horizontal(|ui| {
        if ui
            .add_enabled(!busy, egui::Button::new(START_LABEL))
            .clicked()
        {
            act = Some(Command::Start);
        }
        if view.starting.is_some() {
            ui.label("Preparing the payloads ...");
        }
        if let (Some(run), Some(status)) = (run, status) {
            let going = matches!(status.state, State::Running | State::Paused);
            let label = if run.is_paused() { "Resume" } else { "Pause" };
            if ui.add_enabled(going, egui::Button::new(label)).clicked() {
                run.set_paused(!run.is_paused());
            }
            if ui.add_enabled(going, egui::Button::new("Cancel")).clicked() {
                run.cancel();
            }
        }
        ui.checkbox(&mut view.only_different, "Show only answers that differ");
    });
    act
}

fn status_text(status: &Status) -> String {
    let state = match status.state {
        State::Running => "Running",
        State::Paused => "Paused",
        State::Stopping => "Stopping",
        State::Finished => "Finished",
        State::Cancelled => "Cancelled",
        State::Failed => "Failed",
    };
    let mut text = webprobe_core::util::plurals(format!(
        "{state}: {} request(s) sent over {} connection(s), {} answered, {} different, {:.0} a second",
        status.sent, status.connections, status.answered, status.different, status.per_second
    ));
    if !status.note.is_empty() {
        text.push_str(". ");
        text.push_str(&status.note);
    }
    text
}

fn results(ui: &mut Ui, view: &mut FastSendView, run: &Run) -> Option<Command> {
    let mut act = None;
    let mut pick = None;
    let mut state = view.table.clone();
    let widths = state.view();
    let (rows, columns, sel) = (&view.results.rows, &view.columns, view.sel);
    let height = (ui.available_height() * 0.5).max(120.0);
    table::table_body(
        ui,
        "fast_send_results",
        columns,
        &view.results.order,
        &mut state,
        ROW_HEIGHT,
        height,
        &mut |&i, ui| {
            let Some(row) = rows.get(i) else { return };
            let line = egui::Rect::from_min_size(
                ui.cursor().min,
                egui::vec2(ui.available_width(), ROW_HEIGHT),
            );
            if sel == Some(row.number) {
                ui.painter().rect_filled(line, 0.0, theme::selection_bg());
            }
            let cells = row_cells(row);
            let click = ui
                .horizontal(|ui| table::cells(ui, columns, &widths, ROW_HEIGHT, &cells))
                .response
                .interact(egui::Sense::click());
            if click.clicked() || click.secondary_clicked() {
                pick = Some(row.number);
            }
            click.context_menu(|ui| {
                if ui.button("Send to Repeater").clicked() {
                    act = Some(Command::Repeater(row.clone(), run.target().clone()));
                    ui.close();
                }
                table::copy_menu(ui);
            });
        },
    );
    view.table = state;
    if pick.is_some() {
        view.sel = pick;
    }
    let log = run.log();
    if !log.is_empty() {
        egui::CollapsingHeader::new("Script log")
            .id_salt("fast_send_log")
            .show(ui, |ui| {
                for line in &log {
                    ui.label(RichText::new(line).size(12.0).monospace());
                }
            });
    }
    let chosen = view
        .sel
        .and_then(|n| view.results.rows.iter().find(|r| r.number == n).cloned());
    let height = ui.available_height().max(140.0);
    let request = chosen.as_ref().map(|r| &r.request[..]);
    let response = chosen
        .as_ref()
        .map(|r| &r.response[..])
        .filter(|r| !r.is_empty());
    ui.columns(2, |sides| {
        msgpane::message_pane(
            &mut sides[0],
            "fast_send_request",
            "Request",
            request,
            &mut view.req_pane,
            false,
            height,
        );
        msgpane::message_pane(
            &mut sides[1],
            "fast_send_response",
            "Response",
            response,
            &mut view.resp_pane,
            true,
            height,
        );
    });
    act
}

/// The options the form asks for; the engine has the last word on them.
fn options(form: &Form, encoding: PayloadEncoding) -> Result<Options, String> {
    Ok(Options {
        connections: form.connections,
        pipeline: form.pipeline,
        gate: if form.use_script { 0 } else { form.gate },
        limits: Limits::new(form.rate, form.total).map_err(|e| e.to_string())?,
        learn: form.learn,
        encoding,
        ..Options::default()
    })
}

/// What the tab gives a run.
pub(crate) struct Attack {
    /// With its marks, the Host header already updated.
    pub request: String,
    pub target: String,
    pub kind: AttackType,
    pub encoding: PayloadEncoding,
    /// The first payload set is an empty list: no error for a script.
    pub no_words: bool,
}

/// Make the payloads with `sets` and start the run, on a worker thread: an
/// extension or the Collaborator may have to supply them.
pub(crate) fn start(
    view: &mut FastSendView,
    shared: &Arc<Shared>,
    attack: Attack,
    sets: impl FnOnce(&str, &intruder::Template) -> Result<Vec<SetSpec>, String> + Send + 'static,
) {
    let form = &view.form;
    let options = match options(form, attack.encoding) {
        Ok(options) => options,
        Err(e) => {
            view.error = e;
            return;
        }
    };
    let source = form.use_script.then(|| form.script.clone());
    let repeat = form.repeat;
    let (request, target, kind) = (attack.request, attack.target, attack.kind);
    let no_words = attack.no_words;
    let (waker, shared) = (shared.clone(), shared.clone());
    let (tx, rx) = std::sync::mpsc::channel();
    let prepare = move || -> Result<(), String> {
        let template = intruder::Template::parse(&request).map_err(|e| e.to_string())?;
        let marked = template.positions() > 0;
        // A script need not use the words, so an empty set is no error for it.
        let sets = if marked && !(source.is_some() && no_words) {
            sets(&request, &template)?
        } else {
            Vec::new()
        };
        let text = |e: fast_send::FastSendError| e.to_string();
        let plan = match source {
            Some(source) => {
                let words = first_words(&sets);
                let script = script::load(source.as_bytes(), words).map_err(|e| e.to_string())?;
                Plan::from_script(&request, &target, script, options).map_err(text)?
            }
            None if marked => Plan::from_sets(&request, &target, kind, &sets, options)
                .and_then(|plan| plan.repeated(repeat))
                .map_err(text)?,
            None => {
                Plan::from_words(&request, &target, &[], repeat, options).map_err(text)?
            }
        };
        fast_send::start(&shared, plan).map_err(text)?;
        Ok(())
    };
    webprobe_core::util::spawn_contained("fast-send-prepare", move || {
        let _ = tx.send(prepare());
        waker.wake();
    });
    view.error.clear();
    view.starting = Some(rx);
}

/// The words a script gets: the first payload set.
fn first_words(sets: &[SetSpec]) -> Vec<String> {
    match sets.first() {
        Some(SetSpec::List(words)) => words.clone(),
        Some(SetSpec::PerPosition(lists)) => lists.first().cloned().unwrap_or_default(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests;
