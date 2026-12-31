//! Target > Site map > "Compare site maps": Burp's three-step wizard (site
//! map sources, request matching, response comparison) and the results
//! window (a table of Deleted / Added / Modified / Unmodified items with the
//! two responses side by side, differences highlighted). The engine is
//! webprobe_core::sitemap_compare; loading and re-requesting run on a
//! background thread.

use crate::dialog::WindowExt as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use webprobe_core::sync::Mutex;

use eframe::egui::{self, RichText};
use webprobe_core::net::HistEntry;
use webprobe_core::sitemap_compare::{
    self as smc, MatchOptions, ParamMatch, Rerequest, ResponseOptions, Row, Status,
};

use crate::background_view::{Build, Stop};
use crate::compare_view::{Drawn, Look, Made};
use crate::row_cache::RowCache;
use crate::table::{self, Column, TableState};
use crate::theme;
use webprobe_core::compare::{self, Comparison};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    /// The site map in the Target tab.
    Current,
    /// The site map saved in a project file.
    Project,
    /// Site map 1, requested again in the current session context (only for
    /// site map 2).
    Rerequest,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Items {
    All,
    /// The branch the wizard was opened on.
    Branch,
    InScope,
}

/// The compare run's outcome once the worker finishes.
type CompareOutcome = Option<Result<Vec<Row>, String>>;

struct Job {
    /// Requests a re-request run will make; 0 until that is known.
    total: Arc<AtomicUsize>,
    done: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    result: Arc<Mutex<CompareOutcome>>,
}

pub struct CompareUi {
    pub open: bool,
    step: usize,
    origin: String,
    branch: String,
    src: [Source; 2],
    path: [String; 2],
    items: Items,
    m_method: bool,
    m_query: bool,
    m_query_names: bool,
    m_query_ignore: String,
    m_body: bool,
    m_body_names: bool,
    m_body_ignore: String,
    m_headers: bool,
    m_ignore_headers: String,
    rerequest: Rerequest,
    r_headers: bool,
    r_ignore_headers: String,
    r_only_headers: String,
    r_forms: bool,
    r_ignore_fields: String,
    r_only_fields: String,
    r_whitespace: bool,
    r_text_only: bool,
    job: Option<Job>,
    results: Option<Vec<Row>>,
    sel: Option<usize>,
    hide_unmodified: bool,
    shown: Shown,
}

/// What the results window draws of `results`.
#[derive(Default)]
struct Shown {
    /// The rows of the table, as (number, place in the results), for "Hide
    /// unmodified items" on or off.
    rows: RowCache<bool, Vec<(usize, usize)>>,
    table: TableState,
    /// The two responses of a row, compared.
    compared: Option<(usize, Made)>,
    comparing: Build<Comparison>,
    drawn: Drawn,
}

impl Default for CompareUi {
    fn default() -> Self {
        let m = MatchOptions::default();
        let r = ResponseOptions::default();
        Self {
            open: false,
            step: 0,
            origin: String::new(),
            branch: "/".into(),
            src: [Source::Current, Source::Rerequest],
            path: [String::new(), String::new()],
            items: Items::All,
            m_method: m.method,
            m_query: true,
            m_query_names: true,
            m_query_ignore: String::new(),
            m_body: true,
            m_body_names: true,
            m_body_ignore: m.body.map_or(String::new(), |b| b.ignore.join(", ")),
            m_headers: m.headers,
            m_ignore_headers: m.ignore_headers.join(", "),
            rerequest: Rerequest::default(),
            r_headers: r.headers,
            r_ignore_headers: r.ignore_headers.join(", "),
            r_only_headers: r.only_headers.join(", "),
            r_forms: r.form_values,
            r_ignore_fields: r.ignore_fields.join(", "),
            r_only_fields: r.only_fields.join(", "),
            r_whitespace: r.ignore_whitespace,
            r_text_only: r.text_only,
            job: None,
            results: None,
            sel: None,
            hide_unmodified: false,
            shown: Shown::default(),
        }
    }
}

fn list(s: &str) -> Vec<String> {
    smc::parse_list(s)
}

fn project_site_map(path: &str) -> Result<Vec<HistEntry>, String> {
    let data = webprobe_core::project::load(std::path::Path::new(path.trim()))?;
    let mut v: Vec<HistEntry> = data
        .history
        .iter()
        .map(webprobe_core::project::ProjectHistory::to_entry)
        .collect();
    v.extend(
        data.crawl_items
            .iter()
            .map(webprobe_core::project::ProjectHistory::to_entry),
    );
    Ok(v)
}

impl CompareUi {
    /// Stop a comparison that is still re-requesting.
    pub fn stop(&self) {
        if let Some(job) = &self.job {
            job.stop.store(true, Ordering::SeqCst);
        }
    }

    /// Open the wizard from a site map node.
    pub fn open_for(&mut self, origin: &str, branch: &str) {
        self.open = true;
        self.step = 0;
        self.origin = origin.to_string();
        self.branch = if branch.is_empty() {
            "/".into()
        } else {
            branch.to_string()
        };
    }

    fn match_options(&self) -> MatchOptions {
        MatchOptions {
            method: self.m_method,
            query: self.m_query.then(|| ParamMatch {
                names_only: self.m_query_names,
                ignore: list(&self.m_query_ignore),
            }),
            body: self.m_body.then(|| ParamMatch {
                names_only: self.m_body_names,
                ignore: list(&self.m_body_ignore),
            }),
            headers: self.m_headers,
            ignore_headers: list(&self.m_ignore_headers),
        }
    }

    fn response_options(&self) -> ResponseOptions {
        ResponseOptions {
            headers: self.r_headers,
            ignore_headers: list(&self.r_ignore_headers),
            only_headers: list(&self.r_only_headers),
            form_values: self.r_forms,
            ignore_fields: list(&self.r_ignore_fields),
            only_fields: list(&self.r_only_fields),
            ignore_whitespace: self.r_whitespace,
            text_only: self.r_text_only,
        }
    }

    fn start(&mut self, app_shared: &Arc<webprobe_core::net::Shared>) {
        if self.src[0] == Source::Rerequest {
            return;
        }
        let job = Job {
            total: Arc::default(),
            done: Arc::default(),
            stop: Arc::default(),
            result: Arc::default(),
        };
        let (total, done, stop, result, shared) = (
            job.total.clone(),
            job.done.clone(),
            job.stop.clone(),
            job.result.clone(),
            app_shared.clone(),
        );
        let (m, r) = (self.match_options(), self.response_options());
        let (src, path, how) = (self.src, self.path.clone(), self.rerequest);
        let (items, origin, branch) = (self.items, self.origin.clone(), self.branch.clone());
        // The site map as it is now, whatever comes in during the run.
        let current = crate::site_index::site_entries(app_shared, |_| true);
        // Reading a project file can take a second or more: it is done on
        // the worker, with the comparison, not on the UI thread.
        crate::util::try_spawn_named("sitemap-compare", move || {
            let side = |i: usize| -> Result<Option<Vec<HistEntry>>, String> {
                let map = match src[i] {
                    Source::Current => current.iter().map(|e| (**e).clone()).collect(),
                    Source::Project => project_site_map(&path[i])?,
                    Source::Rerequest => return Ok(None),
                };
                Ok(Some(restrict(&shared, items, &origin, &branch, map)))
            };
            let outcome = match (side(0), side(1)) {
                (Ok(Some(mut left)), Ok(right)) => {
                    let mut left_out = Vec::new();
                    if right.is_none() && !how.changing {
                        (left, left_out) = smc::split_changing(left);
                    }
                    let right = right.unwrap_or_else(|| {
                        total.store(left.len(), Ordering::SeqCst);
                        let fresh = smc::rerequest(&shared, &left, how, &stop, &done);
                        // What was not asked for before Stop is not missing.
                        left.truncate(fresh.len());
                        fresh
                    });
                    let mut rows = smc::compare(&left, &right, &m, &r);
                    rows.extend(smc::not_requested(left_out, &m));
                    Ok(rows)
                }
                (Err(e), _) | (_, Err(e)) => Err(e),
                (Ok(None), _) => Ok(Vec::new()),
            };
            *result.lock() = Some(outcome);
            shared.wake();
        })
        .expect("site map comparison thread");
        // Earlier results stay until this run has its own.
        self.job = Some(job);
        self.step = 3;
    }
}

/// Restrict a site map to the chosen items.
fn restrict(
    shared: &webprobe_core::net::Shared,
    items: Items,
    origin: &str,
    branch: &str,
    v: Vec<HistEntry>,
) -> Vec<HistEntry> {
    match items {
        Items::All => v,
        Items::Branch => v
            .into_iter()
            .filter(|e| {
                crate::site_index::origin_of(e) == origin && smc::path_in_branch(&e.path, branch)
            })
            .collect(),
        Items::InScope => v
            .into_iter()
            .filter(|e| webprobe_core::net::in_scope(shared, &crate::site_index::url_of(e)))
            .collect(),
    }
}

fn source_picker(
    ui: &mut egui::Ui,
    id: &str,
    title: &str,
    src: &mut Source,
    path: &mut String,
    allow_rerequest: bool,
) {
    ui.label(
        RichText::new(title)
            .strong()
            .size(13.0)
            .color(theme::accent()),
    );
    ui.radio_value(src, Source::Current, "Use current site map");
    ui.horizontal(|ui| {
        ui.radio_value(src, Source::Project, "Load from project file");
        ui.add_enabled_ui(*src == Source::Project, |ui| {
            crate::file_chooser::path_field(
                ui,
                id,
                path,
                "/path/to/project.json",
                350.0,
                crate::file_chooser::Mode::Open,
            );
        });
    });
    if allow_rerequest {
        ui.radio_value(
            src,
            Source::Rerequest,
            "Request site map 1 in a different session context",
        );
    }
}

/// What is still compared when an option is off.
fn only_these(ui: &mut egui::Ui, on: bool, label: &str, names: &mut String) {
    ui.add_enabled_ui(on, |ui| {
        ui.indent(label, |ui| {
            ui.horizontal(|ui| {
                ui.label(label);
                ui.add(egui::TextEdit::singleline(names).desired_width(330.0));
            });
        });
    });
}

fn c(rgb: u32) -> egui::Color32 {
    egui::Color32::from_rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
}

fn status_colour(s: &Status) -> egui::Color32 {
    match s {
        Status::Deleted => c(0xEE95A1),
        Status::Added => c(0x9BCF88),
        Status::Modified { .. } => c(0x9FBBD4),
        Status::NoResponse | Status::NotRequested => c(0xF2C879),
        Status::Unmodified | Status::NotCompared => egui::Color32::TRANSPARENT,
    }
}

/// Draw the wizard / progress / results window (once per frame).
pub fn window(app: &mut crate::App, ctx: &egui::Context) {
    if !app.eng.compare.open {
        return;
    }
    let shared = app.shared.clone();
    let st = &mut app.eng.compare;
    // Pick up a finished job.
    let finished = st.job.as_ref().map(|job| job.result.lock().take());
    match finished {
        Some(Some(res)) => {
            match res {
                Ok(rows) => {
                    st.results = Some(rows);
                    st.sel = None;
                    st.shown = Shown::default();
                }
                Err(e) => {
                    // Back to the last wizard page, settings as they were.
                    st.step = 2;
                    crate::feedback::toast(
                        crate::feedback::Level::Error,
                        format!("Site map comparison: {e}"),
                    );
                }
            }
            st.job = None;
        }
        Some(None) => ctx.request_repaint_after(std::time::Duration::from_millis(200)),
        None => {}
    }
    let mut open = true;
    let title = match (&st.results, st.step) {
        (Some(rows), 3) => {
            format!("Site map comparison: {}", smc::summary(rows))
        }
        (_, 3) => "Site map comparison".to_string(),
        _ => format!("Compare site maps - step {} of 3", st.step + 1),
    };
    crate::dialog::window(title)
        // Wizard and results are separate windows, each with its own size.
        .id(egui::Id::unique(("sitemap_compare", st.step == 3)))
        .default_pos(theme::window_pos(ctx))
        .resizable(true)
        .default_width(if st.step == 3 { 1100.0 } else { 640.0 })
        .default_height(if st.step == 3 { 640.0 } else { 420.0 })
        .show_dialog(ctx, &mut open, |ui| match st.step {
            0 => {
                ui.label(RichText::new("Choose the two site maps. Site map 2 can be site map 1 requested again in another session context: configure session handling rules for the Target tool first.").size(12.5).color(theme::ink_dim()));
                ui.add_space(6.0);
                source_picker(ui, "sitemap_compare_project_1", "Site map 1", &mut st.src[0], &mut st.path[0], false);
                ui.add_space(6.0);
                let (s2, p2) = (&mut st.src[1], &mut st.path[1]);
                source_picker(ui, "sitemap_compare_project_2", "Site map 2", s2, p2, true);
                ui.add_enabled_ui(st.src[1] == Source::Rerequest, |ui| {
                    ui.indent("again", |ui| {
                        ui.horizontal(|ui| {
                            let how = &mut st.rerequest;
                            ui.label("Requests at once:");
                            ui.add(egui::DragValue::new(&mut how.threads).range(1..=50));
                            ui.label("Retries without an answer:");
                            ui.add(egui::DragValue::new(&mut how.retries).range(0..=20));
                            ui.label("Pause before a retry:");
                            let pause = egui::DragValue::new(&mut how.pause_ms);
                            ui.add(pause.range(0..=600_000).suffix(" ms"));
                        });
                        ui.checkbox(
                            &mut st.rerequest.changing,
                            "Also send requests that may change something (POST, PUT, DELETE and others)",
                        );
                    });
                });
                ui.add_space(6.0);
                ui.label(RichText::new("Items").strong().size(13.0).color(theme::accent()));
                ui.radio_value(&mut st.items, Items::All, "All site map items");
                ui.radio_value(&mut st.items, Items::Branch, format!("Selected branch only ({}{})", st.origin, st.branch));
                ui.radio_value(&mut st.items, Items::InScope, "In-scope items only");
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Next").clicked() {
                        st.step = 1;
                    }
                });
            }
            1 => {
                ui.label(RichText::new("Request matching: requests are matched on the URL file path and the options below.").size(12.5).color(theme::ink_dim()));
                ui.add_space(6.0);
                ui.add_enabled(false, egui::Checkbox::new(&mut true, "URL file path"));
                ui.checkbox(&mut st.m_method, "HTTP method");
                ui.checkbox(&mut st.m_query, "URL query string");
                ui.add_enabled_ui(st.m_query, |ui| {
                    ui.indent("q", |ui| {
                        ui.checkbox(&mut st.m_query_names, "Match parameter names only");
                        ui.horizontal(|ui| {
                            ui.label("Ignore these parameters:");
                            ui.add(egui::TextEdit::singleline(&mut st.m_query_ignore).desired_width(260.0));
                        });
                    });
                });
                ui.checkbox(&mut st.m_body, "Request body");
                ui.add_enabled_ui(st.m_body, |ui| {
                    ui.indent("b", |ui| {
                        ui.checkbox(&mut st.m_body_names, "Match parameter names only");
                        ui.horizontal(|ui| {
                            ui.label("Ignore these parameters:");
                            ui.add(egui::TextEdit::singleline(&mut st.m_body_ignore).desired_width(260.0));
                        });
                    });
                });
                ui.checkbox(&mut st.m_headers, "Request headers");
                ui.add_enabled_ui(st.m_headers, |ui| {
                    ui.indent("mh", |ui| {
                        ui.label("Ignore these headers:");
                        ui.add(egui::TextEdit::multiline(&mut st.m_ignore_headers).desired_rows(2).desired_width(500.0));
                    });
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Back").clicked() {
                        st.step = 0;
                    }
                    if ui.button("Next").clicked() {
                        st.step = 2;
                    }
                });
            }
            2 => {
                ui.label(RichText::new("Response comparison options.").size(12.5).color(theme::ink_dim()));
                ui.add_space(6.0);
                ui.checkbox(&mut st.r_headers, "Response headers");
                ui.add_enabled_ui(st.r_headers, |ui| {
                    ui.indent("rh", |ui| {
                        ui.label("Ignore these headers:");
                        ui.add(egui::TextEdit::multiline(&mut st.r_ignore_headers).desired_rows(2).desired_width(500.0));
                    });
                });
                only_these(ui, !st.r_headers, "Compare only these headers:", &mut st.r_only_headers);
                ui.checkbox(&mut st.r_forms, "Form field values");
                ui.add_enabled_ui(st.r_forms, |ui| {
                    ui.indent("rf", |ui| {
                        ui.label("Ignore these fields:");
                        ui.add(egui::TextEdit::multiline(&mut st.r_ignore_fields).desired_rows(2).desired_width(500.0));
                    });
                });
                only_these(ui, !st.r_forms, "Compare only these fields:", &mut st.r_only_fields);
                ui.checkbox(&mut st.r_whitespace, "Ignore whitespace-only variations");
                ui.checkbox(&mut st.r_text_only, "Only compare the content of text responses");
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Back").clicked() {
                        st.step = 1;
                    }
                    if ui.button("Compare").clicked() {
                        st.start(&shared);
                    }
                });
            }
            _ => results(ui, st),
        });
    if !open {
        if let Some(job) = &app.eng.compare.job {
            job.stop.store(true, Ordering::SeqCst);
        }
        app.eng.compare.open = false;
    }
}

fn results(ui: &mut egui::Ui, st: &mut CompareUi) {
    if let Some(job) = &st.job {
        let done = job.done.load(Ordering::SeqCst);
        let total = job.total.load(Ordering::SeqCst);
        ui.horizontal(|ui| {
            ui.spinner();
            if total > 0 {
                ui.label(format!(
                    "Requesting site map 1 in the current session: {done} of {total}"
                ));
                ui.add(egui::ProgressBar::new(done as f32 / total as f32).desired_width(240.0));
            } else {
                ui.label("Comparing...");
            }
            if ui.button("Stop").clicked() {
                job.stop.store(true, Ordering::SeqCst);
            }
        });
        return;
    }
    let Some(rows) = st.results.as_ref() else {
        ui.label("No results.");
        return;
    };
    ui.horizontal(|ui| {
        ui.checkbox(&mut st.hide_unmodified, "Hide unmodified items");
        if ui.button("New comparison").clicked() {
            st.step = 0;
        }
    });
    rows_table(ui, rows, &mut st.shown, &mut st.sel, st.hide_unmodified);
    ui.separator();
    let Some((i, row)) = st.sel.and_then(|i| Some((i, rows.get(i)?))) else {
        ui.label(
            RichText::new("Select an item to see both responses.")
                .size(12.5)
                .color(theme::ink_dim()),
        );
        return;
    };
    responses(ui, i, row, &mut st.shown);
}

const ROW_HEIGHT: f32 = 19.0;
const RESULT: usize = 8;

fn rows_table(
    ui: &mut egui::Ui,
    rows: &[Row],
    shown: &mut Shown,
    sel: &mut Option<usize>,
    hide_unmodified: bool,
) {
    let order = shown.rows.rows_for(hide_unmodified, || {
        let visible = smc::visible_rows(rows, hide_unmodified);
        (1..).zip(visible).collect()
    });
    let columns = [
        Column::right("#", 44.0),
        Column::new("Host", 180.0),
        Column::new("Method", 64.0),
        Column::new("URL", 280.0),
        Column::new("Status 1", 64.0),
        Column::right("Length 1", 70.0),
        Column::new("Status 2", 64.0),
        Column::right("Length 2", 70.0),
        Column::new("Result", 170.0),
    ];
    let height = ui.available_height() * 0.45;
    let view = shown.table.view();
    let mut draw = |&(number, i): &(usize, usize), ui: &mut egui::Ui| {
        let r = &rows[i];
        let e = r.any();
        // Body length, as the site map's Length column shows it.
        let side = |x: &Option<HistEntry>| {
            x.as_ref()
                .map(|e| (e.status.clone(), e.resp_len.to_string()))
                .unwrap_or_default()
        };
        let (s1, l1) = side(&r.left);
        let (s2, l2) = side(&r.right);
        let at = ui.cursor().min;
        if *sel == Some(i) {
            let size = egui::vec2(ui.available_width(), ROW_HEIGHT);
            let rect = egui::Rect::from_min_size(at, size);
            ui.painter().rect_filled(rect, 0.0, theme::selection_bg());
        }
        let colour = status_colour(&r.status);
        let coloured = colour != egui::Color32::TRANSPARENT;
        if coloured && view.is_visible(RESULT) {
            let left: f32 = (0..RESULT)
                .filter(|&n| view.is_visible(n))
                .map(|n| view.width_of(&columns, n) + table::DIVIDER)
                .sum();
            let size = egui::vec2(view.width_of(&columns, RESULT), ROW_HEIGHT);
            let rect = egui::Rect::from_min_size(at + egui::vec2(left, 0.0), size);
            ui.painter().rect_filled(rect, 0.0, colour);
        }
        let cells = [
            (0, number.to_string(), None),
            (1, crate::site_index::origin_of(e), None),
            (2, e.method.clone(), None),
            (3, e.path.clone(), None),
            (4, s1, None),
            (5, l1, None),
            (6, s2, None),
            (7, l2, None),
            (
                RESULT,
                r.status.label(),
                coloured.then_some(egui::Color32::BLACK),
            ),
        ];
        if table::select_row(ui, &columns, &view, ROW_HEIGHT, false, &cells) {
            *sel = Some(i);
        }
    };
    table::table_body(
        ui,
        "smc_rows",
        &columns,
        &order[..],
        &mut shown.table,
        ROW_HEIGHT,
        height,
        &mut draw,
    );
}

/// The two responses of row `i`, compared by words.
fn responses(ui: &mut egui::Ui, i: usize, row: &Row, shown: &mut Shown) {
    if shown.compared.as_ref().is_none_or(|(of, _)| *of != i) {
        let response = |e: &Option<HistEntry>| {
            let e = e.as_ref()?;
            Some((e.resp_raw.clone()?, e.resp_len))
        };
        let (a, a_len) = response(&row.left).unwrap_or_default();
        let (b, b_len) = response(&row.right).unwrap_or_default();
        // A comparison may take seconds; one of up to 64 KB is done at once.
        let size = (a_len + b_len) / 32;
        let compare = move |_: &Stop| compare::compare(&a, &b, compare::Unit::Words);
        let key = i.to_string();
        shown.compared = (shown.comparing)
            .get(ui.ctx(), "compare-responses", &key, size, compare)
            .map(|made| (i, made.into()));
    }
    let Some((_, made)) = &shown.compared else {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label("Comparing the responses...");
        });
        return;
    };
    let look = Look {
        hex: false,
        dots: false,
        font_size: 12.0,
    };
    let drawn = &mut shown.drawn;
    ui.columns(2, |cols| {
        for (side, col) in cols.iter_mut().enumerate() {
            col.label(
                RichText::new(if side == 0 {
                    "Site map 1 response"
                } else {
                    "Site map 2 response"
                })
                .strong()
                .size(12.5),
            );
            egui::ScrollArea::both()
                .id_salt(("smc_resp", side))
                .auto_shrink([false, false])
                .show(col, |ui| {
                    let text = drawn.side(side, made, look);
                    ui.label(text.laid_out(ui, ui.available_width(), None));
                });
        }
    });
}
