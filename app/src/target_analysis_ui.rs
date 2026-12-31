//! Engagement tools > Analyze target: the window over
//! [`webprobe_core::target_analysis`] for one host or branch of the site map,
//! with "Save report". A URL shows what it takes and one of its requests; a
//! parameter shows the URLs that take it.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use eframe::egui;
use webprobe_core::target_analysis::{
    Taken, TargetAnalysis, UrlRow, analyze, report_html, selects,
};

use crate::dialog::WindowExt as _;
use crate::net::{HistEntry, Shared};
use crate::table;

const ROW: f32 = 19.0;

/// How much of a request is shown.
const SHOWN_BYTES: usize = 64 * 1024;

const TABS: [&str; 4] = ["Summary", "Dynamic URLs", "Static URLs", "Parameters"];

#[derive(Default)]
pub struct State {
    pub open: Option<Box<Analyzer>>,
}

/// One analysis: being made on a worker, then shown.
pub struct Analyzer {
    /// The host or branch, as a URL.
    pub target: String,
    origin: String,
    branch: String,
    shared: Arc<Shared>,
    build: crate::background_view::Build<TargetAnalysis>,
    pub result: Option<Arc<TargetAnalysis>>,
    tab: usize,
    /// The rows selected in the tab's list and in the list under it.
    sel: Option<usize>,
    under_sel: Option<usize>,
    request: Option<Shown>,
    takers: Option<Takers>,
    urls: table::TableState,
    params: table::TableState,
    under: table::TableState,
}

/// The URLs that take the parameter `param` (a row of the list), each with a
/// value and the item that sent it. Kept, as a cookie is taken by every URL.
struct Takers {
    param: usize,
    rows: Vec<[String; 2]>,
    items: Vec<u64>,
}

/// The request under the lists.
struct Shown {
    item: u64,
    entry: Option<HistEntry>,
    text: String,
}

/// The item `id` of `url`: history and the crawl number theirs apart.
fn find_item(shared: &Shared, id: u64, url: &str) -> Option<HistEntry> {
    let is_it = |e: &HistEntry| {
        let whole = crate::site_index::url_of(e);
        whole.split(['?', '#']).next() == Some(url)
    };
    (shared.history.get(id).filter(is_it)).or_else(|| shared.crawl.items.get(id).filter(is_it))
}

impl Shown {
    fn of(shared: &Shared, item: u64, url: &str) -> Self {
        let entry = find_item(shared, item, url);
        let text = entry.as_ref().map_or_else(String::new, |e| {
            let shown = &e.req_raw[..e.req_raw.len().min(SHOWN_BYTES)];
            let mut text = String::from_utf8_lossy(shown).replace("\r\n", "\n");
            if shown.len() < e.req_raw.len() {
                text.push_str("\n[the rest is not shown]");
            }
            text
        });
        Shown { item, entry, text }
    }
}

impl State {
    /// Analyze the site map's items in the branch `branch` of `origin`;
    /// another target replaces the one on screen.
    pub fn open_for(&mut self, shared: &Arc<Shared>, origin: &str, branch: &str) {
        self.open = Some(Box::new(Analyzer {
            target: format!("{origin}{branch}"),
            origin: origin.to_string(),
            branch: branch.to_string(),
            shared: shared.clone(),
            build: Default::default(),
            result: None,
            tab: 0,
            sel: None,
            under_sel: None,
            request: None,
            takers: None,
            urls: table::TableState::default(),
            params: table::TableState::default(),
            under: table::TableState::default(),
        }));
    }
}

/// The saved report's default file name: the target with anything a file
/// name cannot hold replaced.
fn report_name(target: &str) -> String {
    let host = target.split_once("://").map_or(target, |(_, rest)| rest);
    let safe: String = host
        .trim_end_matches('/')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    format!("target-analysis-{safe}.html")
}

impl Analyzer {
    /// Take the worker's answer, or start it. A branch is read whole on a
    /// worker however short it is.
    fn poll(&mut self, ctx: &egui::Context) {
        if self.result.is_some() {
            return;
        }
        let (origin, branch) = (self.origin.clone(), self.branch.clone());
        let shared = self.shared.clone();
        let make = move |stop: &crate::background_view::Stop| {
            let rows = crate::site_index::site_entries(&shared, |e| {
                !stop.is_set() && selects(e, &origin, &branch)
            });
            let chosen = rows.iter().map(|e| &**e).take_while(|_| !stop.is_set());
            analyze(chosen, &AtomicBool::new(false))
        };
        let built = self
            .build
            .get(ctx, "analyze-target", &self.target, usize::MAX, make);
        self.result = built.map(Arc::new);
    }

    /// Draw it; the item to open in Repeater, when that was asked for.
    fn draw(&mut self, ui: &mut egui::Ui) -> Option<HistEntry> {
        let Some(result) = self.result.clone() else {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!("Analyzing {}", self.target));
            });
            return None;
        };
        ui.horizontal(|ui| {
            for (i, label) in TABS.iter().enumerate() {
                if ui.selectable_label(self.tab == i, *label).clicked() && self.tab != i {
                    self.tab = i;
                    self.sel = None;
                    self.under_sel = None;
                    self.request = None;
                    self.takers = None;
                    self.under = table::TableState::default();
                }
            }
            ui.separator();
            if ui.button("Save report").clicked() {
                let html = report_html(&result, &self.target);
                crate::save_as::ask(vec![(report_name(&self.target), html.into_bytes())]);
            }
        });
        ui.separator();
        match self.tab {
            0 => {
                egui::Grid::new("analyze_summary")
                    .num_columns(2)
                    .show(ui, |ui| {
                        for (label, n) in result.summary() {
                            ui.label(label);
                            ui.label(n.to_string());
                            ui.end_row();
                        }
                    });
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(
                        "Made from the site map; nothing was sent. A URL is static when no \
                         request to it carried a parameter in its query string or body; its \
                         response may still be generated. Cookies are listed under Parameters \
                         but not counted as parameters.",
                    )
                    .size(12.0)
                    .color(crate::theme::ink_dim()),
                );
                None
            }
            1 | 2 => {
                let rows = if self.tab == 1 {
                    &result.dynamic_urls
                } else {
                    &result.static_urls
                };
                self.url_list(ui, rows);
                let row = self.sel.and_then(|i| rows.get(i))?;
                if !row.taken.is_empty() {
                    self.taken_list(ui, row);
                }
                let chosen = self.under_sel.and_then(|i| row.taken.get(i));
                self.request(ui, chosen.map_or(row.item, |t| t.item), &row.url)
            }
            _ => {
                self.param_list(ui, &result);
                let param = self.sel?;
                let takers = match self.takers.take() {
                    Some(kept) if kept.param == param => kept,
                    _ => {
                        let found = result.takers(result.parameters.get(param)?);
                        let row = |(u, t): &(&UrlRow, &Taken)| [u.url.clone(), t.value.clone()];
                        Takers {
                            param,
                            rows: found.iter().map(row).collect(),
                            items: found.iter().map(|(_, t)| t.item).collect(),
                        }
                    }
                };
                let columns = [
                    table::Column::new("URL", 480.0),
                    table::Column::new("Value", 260.0),
                ];
                self.list_under(ui, "analyze_takers", &columns, &takers.rows);
                let chosen = self.under_sel.unwrap_or(0);
                let place = takers.rows.get(chosen).zip(takers.items.get(chosen));
                let send = place.and_then(|([url, _], item)| self.request(ui, *item, url));
                self.takers = Some(takers);
                send
            }
        }
    }

    fn url_list(&mut self, ui: &mut egui::Ui, rows: &[UrlRow]) {
        let columns = [
            table::Column::new("URL", 520.0),
            table::Column::new("Parameters", 90.0),
        ];
        let numbered: Vec<usize> = (0..rows.len()).collect();
        let height = list_height(ui, self.sel.is_some());
        let view = self.urls.view();
        let mut clicked = None;
        table::table_body(
            ui,
            "analyze_urls",
            &columns,
            &numbered,
            &mut self.urls,
            ROW,
            height,
            &mut |&i, ui| {
                let u = &rows[i];
                let cells = [
                    (0, u.url.clone(), None),
                    (1, u.parameters().count().to_string(), None),
                ];
                if table::select_row(ui, &columns, &view, ROW, self.sel == Some(i), &cells) {
                    clicked = Some(i);
                }
            },
        );
        self.select(clicked);
    }

    fn param_list(&mut self, ui: &mut egui::Ui, result: &TargetAnalysis) {
        let columns = [
            table::Column::new("Name", 260.0),
            table::Column::new("Type", 90.0),
            table::Column::new("URLs", 70.0),
        ];
        let numbered: Vec<usize> = (0..result.parameters.len()).collect();
        let height = list_height(ui, self.sel.is_some());
        let view = self.params.view();
        let mut clicked = None;
        table::table_body(
            ui,
            "analyze_params",
            &columns,
            &numbered,
            &mut self.params,
            ROW,
            height,
            &mut |&i, ui| {
                let p = &result.parameters[i];
                let cells = [
                    (0, p.name.clone(), None),
                    (1, p.kind.label().to_string(), None),
                    (2, p.urls.to_string(), None),
                ];
                if table::select_row(ui, &columns, &view, ROW, self.sel == Some(i), &cells) {
                    clicked = Some(i);
                }
            },
        );
        self.select(clicked);
    }

    fn select(&mut self, clicked: Option<usize>) {
        if clicked.is_some() && clicked != self.sel {
            self.sel = clicked;
            self.under_sel = None;
        }
    }

    /// What the selected URL took.
    fn taken_list(&mut self, ui: &mut egui::Ui, row: &UrlRow) {
        let rows: Vec<[String; 3]> = row
            .taken
            .iter()
            .map(|t| [t.name.clone(), t.kind.label().to_string(), t.value.clone()])
            .collect();
        let columns = [
            table::Column::new("Name", 200.0),
            table::Column::new("Type", 90.0),
            table::Column::new("Value", 440.0),
        ];
        self.list_under(ui, "analyze_taken", &columns, &rows);
    }

    /// The list of the selected row's details, whose selection picks the
    /// request shown.
    fn list_under<const N: usize>(
        &mut self,
        ui: &mut egui::Ui,
        id: &str,
        columns: &[table::Column; N],
        rows: &[[String; N]],
    ) {
        ui.separator();
        let numbered: Vec<usize> = (0..rows.len()).collect();
        let most = ui.available_height() * 0.4;
        let height = (rows.len() as f32 * (ROW + 2.0)).clamp(ROW * 2.0, most.max(ROW * 2.0));
        let view = self.under.view();
        let mut clicked = None;
        table::table_body(
            ui,
            id,
            columns,
            &numbered,
            &mut self.under,
            ROW,
            height,
            &mut |&i, ui| {
                // A value may have line breaks; its cell has one line.
                let cells: Vec<_> = (rows[i].iter().enumerate())
                    .map(|(n, text)| (n, text.replace(['\r', '\n'], " "), None))
                    .collect();
                if table::select_row(ui, columns, &view, ROW, self.under_sel == Some(i), &cells) {
                    clicked = Some(i);
                }
            },
        );
        if clicked.is_some() {
            self.under_sel = clicked;
        }
    }

    /// The request `item` of `url`, and a button that opens it in Repeater.
    fn request(&mut self, ui: &mut egui::Ui, item: u64, url: &str) -> Option<HistEntry> {
        if self.request.as_ref().is_none_or(|s| s.item != item) {
            self.request = Some(Shown::of(&self.shared, item, url));
        }
        let shown = self.request.as_ref()?;
        ui.separator();
        let Some(entry) = &shown.entry else {
            ui.label("The request is no longer in the site map.");
            return None;
        };
        let send = ui.button("Send to Repeater").clicked();
        egui::ScrollArea::both()
            .id_salt("analyze_request")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let text = egui::RichText::new(&shown.text).monospace().size(12.0);
                ui.add(egui::Label::new(text).selectable(true).extend());
            });
        send.then(|| entry.clone())
    }
}

/// The height of a tab's list: all there is until a row is selected.
fn list_height(ui: &egui::Ui, selected: bool) -> f32 {
    ui.available_height() * if selected { 0.4 } else { 1.0 }
}

/// The analyzer window, while one is open; the item to open in Repeater, when
/// that was asked for.
pub fn window(state: &mut State, ctx: &egui::Context) -> Option<HistEntry> {
    let a = state.open.as_mut()?;
    a.poll(ctx);
    let mut open = true;
    let mut send = None;
    crate::dialog::panel(format!("Analyze target | {}", a.target))
        .id(egui::Id::unique("target_analyzer"))
        .default_pos(crate::theme::window_pos(ctx))
        .default_size(egui::vec2(800.0, 560.0))
        .show_panel(ctx, &mut open, |ui| send = a.draw(ui));
    // Closing it stops a build in flight.
    if !open {
        state.open = None;
    }
    send
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_report_is_named_after_its_target() {
        assert_eq!(
            report_name("http://h.test:8080/api/"),
            "target-analysis-h.test_8080_api.html"
        );
    }
}
