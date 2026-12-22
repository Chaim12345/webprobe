//! Engagement tools > Analyze target: the window over
//! [`webprobe_core::target_analysis`] for one host or branch of the site map,
//! with "Save report".

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use eframe::egui;
use webprobe_core::target_analysis::{TargetAnalysis, analyze, report_html, selects};

use crate::dialog::WindowExt as _;
use crate::net::HistRow;
use crate::table;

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
    /// What the worker reads, until it has taken them.
    rows: Option<Vec<HistRow>>,
    build: crate::background_view::Build<TargetAnalysis>,
    pub result: Option<Arc<TargetAnalysis>>,
    tab: usize,
    urls: table::TableState,
    params: table::TableState,
}

impl State {
    /// Analyze the branch `branch` of `origin` from `rows`, the site map's
    /// items; another target replaces the one on screen.
    pub fn open_for(&mut self, origin: &str, branch: &str, rows: Vec<HistRow>) {
        self.open = Some(Box::new(Analyzer {
            target: format!("{origin}{branch}"),
            origin: origin.to_string(),
            branch: branch.to_string(),
            rows: Some(rows),
            build: Default::default(),
            result: None,
            tab: 0,
            urls: table::TableState::default(),
            params: table::TableState::default(),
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
        // Taken by the call that starts the worker; a later call's closure
        // is never run.
        let rows = self.rows.take();
        let (origin, branch) = (self.origin.clone(), self.branch.clone());
        let make = move |stop: &crate::background_view::Stop| {
            let rows = rows.unwrap_or_default();
            let chosen = rows
                .iter()
                .map(|e| &**e)
                .take_while(|_| !stop.is_set())
                .filter(|e| selects(e, &origin, &branch));
            analyze(chosen, &AtomicBool::new(false))
        };
        let built = self
            .build
            .get(ctx, "analyze-target", &self.target, usize::MAX, make);
        self.result = built.map(Arc::new);
    }

    fn draw(&mut self, ui: &mut egui::Ui) {
        let Some(result) = self.result.clone() else {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!("Analyzing {}", self.target));
            });
            return;
        };
        ui.horizontal(|ui| {
            for (i, label) in TABS.iter().enumerate() {
                ui.selectable_value(&mut self.tab, i, *label);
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
            }
            1 | 2 => {
                let rows = if self.tab == 1 {
                    &result.dynamic_urls
                } else {
                    &result.static_urls
                };
                let cols = [
                    table::Column::new("URL", 520.0),
                    table::Column::new("Parameters", 90.0),
                ];
                let h = ui.available_height();
                let view = self.urls.view();
                table::table_body(
                    ui,
                    "analyze_urls",
                    &cols,
                    &rows[..],
                    &mut self.urls,
                    19.0,
                    h,
                    &mut |u, ui| {
                        ui.horizontal(|ui| {
                            table::cells(
                                ui,
                                &cols,
                                &view,
                                19.0,
                                &[
                                    (0, u.url.clone(), None),
                                    (1, u.parameters.to_string(), None),
                                ],
                            );
                        })
                        .response
                        .interact(egui::Sense::click())
                        .context_menu(table::copy_menu);
                    },
                );
            }
            _ => {
                let cols = [
                    table::Column::new("Name", 260.0),
                    table::Column::new("Type", 90.0),
                    table::Column::new("URLs", 70.0),
                ];
                let h = ui.available_height();
                let view = self.params.view();
                table::table_body(
                    ui,
                    "analyze_params",
                    &cols,
                    &result.parameters[..],
                    &mut self.params,
                    19.0,
                    h,
                    &mut |p, ui| {
                        ui.horizontal(|ui| {
                            table::cells(
                                ui,
                                &cols,
                                &view,
                                19.0,
                                &[
                                    (0, p.name.clone(), None),
                                    (1, p.kind.label().to_string(), None),
                                    (2, p.urls.to_string(), None),
                                ],
                            );
                        })
                        .response
                        .interact(egui::Sense::click())
                        .context_menu(table::copy_menu);
                    },
                );
            }
        }
    }
}

/// The analyzer window, while one is open.
pub fn window(state: &mut State, ctx: &egui::Context) {
    let Some(a) = state.open.as_mut() else {
        return;
    };
    a.poll(ctx);
    let mut open = true;
    crate::dialog::panel(format!("Analyze target | {}", a.target))
        .id(egui::Id::unique("target_analyzer"))
        .default_pos(crate::theme::window_pos(ctx))
        .default_size(egui::vec2(720.0, 440.0))
        .show_panel(ctx, &mut open, |ui| a.draw(ui));
    // Closing it stops a build in flight.
    if !open {
        state.open = None;
    }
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
