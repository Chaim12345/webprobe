//! "Smuggling probe" on one request (ledger NX-13): the window opened from
//! Proxy history, Repeater and the site map, with a row for each technique
//! and the messages behind the selected one. The checks are the scanner's
//! (`webprobe_core::smuggling_probe`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use eframe::egui::{self, RichText, Ui};
use webprobe_core::smuggling_probe::{
    self as sp, ProbeError, ProbeOptions, ProbeReport, ProbeRow, ProbeTarget, ProbeVerdict,
};

use crate::dialog::WindowExt as _;
use crate::net::Shared;
use crate::sync::Mutex;
use crate::{msgpane, table, theme};

/// The menu entry and the window's title.
pub(crate) const LABEL: &str = "Smuggling probe";
const ROW_HEIGHT: f32 = 19.0;

/// What a running probe has handed over since the last frame.
#[derive(Default)]
struct Progress {
    rows: Vec<ProbeRow>,
    done: Option<Result<ProbeReport, ProbeError>>,
}

struct Job {
    stop: Arc<AtomicBool>,
    out: Arc<Mutex<Progress>>,
}

/// A row and its place, which is what a click selects.
struct Shown {
    index: usize,
    row: ProbeRow,
}

struct Dialog {
    target: ProbeTarget,
    url: String,
    /// The method, when the request is not one that only reads.
    unsafe_method: Option<String>,
    follow_ups: bool,
    record: bool,
    job: Option<Job>,
    /// Counts the runs, so a pane never takes one run's message for
    /// another's.
    run: usize,
    rows: Vec<Shown>,
    /// How the last run ended.
    outcome: Option<String>,
    /// The selected row and which of its exchanges is shown.
    sel: Option<(usize, usize)>,
    columns: [table::Column; 4],
    table: table::TableState,
    req_pane: msgpane::PaneState,
    resp_pane: msgpane::PaneState,
}

impl Drop for Dialog {
    /// Closing or replacing the window ends its run.
    fn drop(&mut self) {
        if let Some(job) = &self.job {
            job.stop.store(true, Ordering::SeqCst);
        }
    }
}

/// Kept in the engagement state.
#[derive(Default)]
pub struct State {
    dialog: Option<Dialog>,
}

impl State {
    /// Open the window on `request`, which goes to `host`:`port`. Nothing is
    /// sent until Start is clicked.
    pub fn open_for(&mut self, https: bool, host: &str, port: u16, request: &[u8]) {
        let target = ProbeTarget::new(https, host, port, request);
        let method = target.method();
        self.dialog = Some(Dialog {
            url: target.url(),
            target,
            unsafe_method: (!matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS"))
                .then_some(method),
            follow_ups: false,
            record: true,
            job: None,
            run: 0,
            rows: Vec::new(),
            outcome: None,
            sel: None,
            columns: [
                table::Column::new("Technique", 260.0),
                table::Column::new("Verdict", 120.0),
                table::Column::new("Longest wait", 230.0),
                table::Column::new("Note", 420.0),
            ],
            table: table::TableState::new(),
            req_pane: msgpane::PaneState::default(),
            resp_pane: msgpane::PaneState::default(),
        });
    }
}

impl Dialog {
    fn start(&mut self, shared: Arc<Shared>) {
        let stop = Arc::new(AtomicBool::new(false));
        let out = Arc::new(Mutex::new(Progress::default()));
        let (s, o) = (stop.clone(), out.clone());
        let target = self.target.clone();
        let options = ProbeOptions {
            follow_ups: self.follow_ups,
            record: self.record,
            ..ProbeOptions::default()
        };
        webprobe_core::util::spawn_contained("smuggling-probe", move || {
            let done = sp::run_on(&shared, &target, &options, &s, &mut |row| {
                o.lock().rows.push(row.clone());
            });
            o.lock().done = Some(done);
        });
        self.run += 1;
        self.rows.clear();
        self.sel = None;
        self.outcome = None;
        self.job = Some(Job { stop, out });
    }

    /// Take what the run has handed over.
    fn poll(&mut self) {
        let Some(job) = &self.job else {
            return;
        };
        let new = std::mem::take(&mut *job.out.lock());
        for row in new.rows {
            let index = self.rows.len();
            self.rows.push(Shown { index, row });
        }
        if let Some(done) = new.done {
            self.job = None;
            self.outcome = Some(match done {
                Ok(report) => report.summary(),
                Err(e) => format!("Not run: {e}"),
            });
        }
    }

    /// What the run is made of; true when Start was clicked.
    fn form(&mut self, ui: &mut Ui) -> bool {
        ui.label(RichText::new(&self.url).strong());
        ui.label(RichText::new(sp::WARNING).color(theme::warn()));
        if let Some(method) = &self.unsafe_method {
            ui.label(
                RichText::new(format!(
                    "This is a {method} request. It is sent many times as a POST, which may change data."
                ))
                .color(theme::ink_dim()),
            );
        }
        let idle = self.job.is_none();
        ui.add_enabled_ui(idle, |ui| {
            ui.checkbox(
                &mut self.follow_ups,
                "Run CL.0 and client-side desync, which put a second request in a body",
            );
            ui.checkbox(&mut self.record, "Record what is found as issues");
        });
        ui.horizontal(|ui| {
            let begin = ui.add_enabled(idle, egui::Button::new("Start")).clicked();
            if let Some(job) = &self.job {
                let stopping = job.stop.load(Ordering::SeqCst);
                if ui
                    .add_enabled(!stopping, egui::Button::new("Stop"))
                    .clicked()
                {
                    job.stop.store(true, Ordering::SeqCst);
                }
                ui.spinner();
                ui.label(if stopping {
                    "Stopping after the request in flight"
                } else {
                    "Probing. The client-side desync check alone can wait a minute"
                });
            }
            if let Some(outcome) = &self.outcome {
                ui.label(outcome);
            }
            begin
        })
        .inner
    }

    fn results(&mut self, ui: &mut Ui) {
        let mut picked = None;
        let selected = self.sel.map(|(row, _)| row);
        let view = self.table.view();
        let columns = &self.columns;
        let height = (ui.available_height() * 0.45).max(120.0);
        table::table_body(
            ui,
            "smuggling_probe_rows",
            columns,
            &self.rows,
            &mut self.table,
            ROW_HEIGHT,
            height,
            &mut |shown: &Shown, ui: &mut Ui| {
                let is_selected = selected == Some(shown.index);
                if is_selected {
                    let rect = egui::Rect::from_min_size(
                        ui.cursor().min,
                        egui::vec2(ui.available_width(), ROW_HEIGHT),
                    );
                    ui.painter().rect_filled(rect, 0.0, theme::selection_bg());
                }
                let r = &shown.row;
                let cells = [
                    (0, r.technique.clone(), None),
                    (1, r.verdict.label().to_string(), colour(r.verdict)),
                    (2, r.timing.clone(), None),
                    (3, r.note.clone(), None),
                ];
                let line = ui
                    .horizontal(|ui| table::cells(ui, columns, &view, ROW_HEIGHT, &cells))
                    .response
                    .interact(egui::Sense::click());
                line.widget_info(|| {
                    egui::WidgetInfo::selected(
                        egui::accesskit::Role::Row,
                        true,
                        is_selected,
                        &r.technique,
                    )
                });
                if line.clicked() {
                    picked = Some(shown.index);
                }
                line.context_menu(table::copy_menu);
            },
        );
        if let Some(row) = picked {
            self.sel = Some((row, 0));
        }
        self.messages(ui);
    }

    /// The selected row's exchanges and the messages of the chosen one.
    fn messages(&mut self, ui: &mut Ui) {
        let Some((row, at)) = self.sel else {
            return;
        };
        let Some(shown) = self.rows.get(row) else {
            return;
        };
        ui.separator();
        ui.label(&shown.row.note);
        if shown.row.exchanges.is_empty() {
            return;
        }
        let mut at = at.min(shown.row.exchanges.len() - 1);
        ui.horizontal_wrapped(|ui| {
            for (i, e) in shown.row.exchanges.iter().enumerate() {
                let label = format!("{}. {}", i + 1, e.role.label());
                if ui.selectable_label(i == at, label).clicked() {
                    at = i;
                }
            }
        });
        self.sel = Some((row, at));
        let e = &shown.row.exchanges[at];
        ui.label(
            RichText::new(match e.millis {
                Some(ms) => format!("{}: {}, {ms} ms", e.role.label(), e.outcome),
                None => format!("{}: {}", e.role.label(), e.outcome),
            })
            .color(theme::ink_dim()),
        );
        let height = ui.available_height().max(160.0);
        let request = &e.evidence.request[..];
        let response = e.evidence.response.as_deref();
        // Equal for equal bytes: a run's rows never change once shown.
        let id = ((self.run * 100 + row) * 100 + at) * 2;
        self.req_pane.stable = Some((id, request.len()));
        self.resp_pane.stable = response.map(|r| (id + 1, r.len()));
        ui.columns(2, |cols| {
            msgpane::message_pane(
                &mut cols[0],
                "smuggling_request",
                "Request",
                Some(request),
                &mut self.req_pane,
                false,
                height,
            );
            msgpane::message_pane(
                &mut cols[1],
                "smuggling_response",
                "Response",
                response,
                &mut self.resp_pane,
                true,
                height,
            );
        });
    }
}

fn colour(verdict: ProbeVerdict) -> Option<egui::Color32> {
    match verdict {
        ProbeVerdict::Vulnerable => Some(theme::bad()),
        ProbeVerdict::Possible | ProbeVerdict::Unreliable => Some(theme::warn()),
        ProbeVerdict::NotFound | ProbeVerdict::NotTried => None,
    }
}

/// Draw the window. Called every frame from `engagement::windows`.
pub(crate) fn window(app: &mut crate::App, ctx: &egui::Context) {
    let Some(d) = app.eng.smuggling.dialog.as_mut() else {
        return;
    };
    d.poll();
    let mut open = true;
    let mut begin = false;
    crate::dialog::window(LABEL)
        .id(egui::Id::unique("smuggling_probe"))
        .default_pos(theme::window_pos(ctx))
        .default_size([860.0, 620.0])
        .show_dialog(ctx, &mut open, |ui| {
            begin = d.form(ui);
            if !d.rows.is_empty() {
                ui.separator();
                d.results(ui);
            }
        });
    if begin {
        d.start(app.shared.clone());
    }
    if d.job.is_some() {
        ctx.request_repaint_after(std::time::Duration::from_millis(200));
    }
    if !open {
        app.eng.smuggling.dialog = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::App;
    use crate::repeater_ops::{MenuEntry, REQUEST_MENU};
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    /// The texts the window paints after three frames.
    fn texts(app: &mut App) -> Vec<String> {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1280.0, 900.0));
        let mut texts = Vec::new();
        for _ in 0..3 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| window(app, ui.ctx()));
            texts.clear();
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape {
                    texts.push(t.galley.text().to_string());
                }
            }
            out.drop_without_applying_deltas();
        }
        texts
    }

    /// Answers every request with 400 and closes.
    fn server() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        webprobe_core::util::spawn_contained("smuggling-ui-server", move || {
            for mut s in l.incoming().flatten() {
                let _ = s.read(&mut [0u8; 8192]);
                let _ = s.write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        port
    }

    #[test]
    fn the_window_warns_first_and_then_shows_a_row_per_technique_and_its_messages() {
        let port = server();
        let mut app = App::new(Shared::in_memory());
        let request = format!("GET /a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        app.eng
            .smuggling
            .open_for(false, "127.0.0.1", port, request.as_bytes());
        let before = texts(&mut app);
        assert!(
            before.iter().any(|t| t.contains("other people use")),
            "{before:?}"
        );
        let shared = app.shared.clone();
        let d = app.eng.smuggling.dialog.as_mut().unwrap();
        assert!(
            d.rows.is_empty() && d.job.is_none(),
            "opening sends nothing"
        );

        d.follow_ups = false;
        d.start(shared);
        let begun = Instant::now();
        while d.job.is_some() && begun.elapsed() < Duration::from_secs(60) {
            d.poll();
            std::thread::yield_now();
        }
        assert_eq!(d.rows.len(), 19);
        assert!(d.outcome.as_deref().unwrap().starts_with("0 findings"));
        d.sel = Some((0, 0));
        let after = texts(&mut app);
        for want in ["CL.TE, plain header", "Not found", "1. Attack", "Request"] {
            assert!(after.iter().any(|t| t == want), "{want} in {after:?}");
        }
    }

    #[test]
    fn a_request_out_of_scope_is_refused_in_the_window() {
        let shared = Shared::in_memory();
        assert!(shared.scope.lock().add_url("http://api.test/", true));
        let mut state = State::default();
        state.open_for(
            true,
            "h.test",
            443,
            b"POST / HTTP/1.1\r\nHost: h.test\r\n\r\n",
        );
        let d = state.dialog.as_mut().unwrap();
        assert_eq!(d.unsafe_method.as_deref(), Some("POST"));
        d.start(shared);
        let begun = Instant::now();
        while d.job.is_some() && begun.elapsed() < Duration::from_secs(60) {
            d.poll();
            std::thread::yield_now();
        }
        assert_eq!(
            d.outcome.as_deref(),
            Some("Not run: https://h.test:443/ is out of Target scope")
        );
        assert!(d.rows.is_empty());
    }

    #[test]
    fn the_repeater_and_site_map_menus_offer_the_probe() {
        let in_repeater = REQUEST_MENU.iter().any(|entry| match entry {
            MenuEntry::Sub("Engagement tools", rows) => rows
                .iter()
                .any(|row| matches!(row, MenuEntry::Item(label, ..) if *label == LABEL)),
            _ => false,
        });
        assert!(in_repeater);
        assert!(
            crate::engagement::ENGAGEMENT_TOOLS
                .iter()
                .any(|(label, ..)| *label == LABEL)
        );
    }
}
