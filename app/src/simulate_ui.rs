//! Engagement tools > "Simulate manual testing" (#2149): the window that
//! says what would be sent and to which hosts, starts the run and stops it.
//! The work and its limits are `webprobe_core::simulate_testing`: only
//! recorded requests of the branch that the Target scope includes, safe
//! methods unless ticked here, a fixed list of harmless payloads, one
//! request at a time.
//!
//! Nothing is sent before Start. The run ends on Stop, when the window is
//! closed, and when the project changes or closes: the state here is
//! dropped then, and dropping it stops the run. Nothing runs while the
//! window is closed.

use std::sync::Arc;
use std::time::Duration;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::simulate_testing::{self as sim, Config, Control, Outcome, Plan, Recorded};

use crate::background_job::Job;
use crate::dialog::WindowExt as _;
use crate::net::{Listed as _, Shared};
use crate::theme;

/// The name in the Engagement tools menu, and the window's title.
pub const LABEL: &str = "Simulate manual testing";

struct Run {
    control: Arc<Control>,
    job: Job<Outcome>,
    /// How many requests it was started for.
    asked: usize,
}

struct Dialog {
    origin: String,
    branch: String,
    /// The tick for methods that can change something. Off in every new
    /// window.
    other_methods: bool,
    max_requests: usize,
    /// The shortest and the longest wait between two requests, in seconds.
    gap: (u64, u64),
    /// The branch's recorded requests being looked through.
    planning: Job<Plan>,
    plan: Option<Plan>,
    run: Option<Run>,
    result: Option<Outcome>,
}

impl Dialog {
    fn config(&self) -> Config {
        Config {
            other_methods: self.other_methods,
            max_requests: self.max_requests,
            min_gap: Duration::from_secs(self.gap.0),
            max_gap: Duration::from_secs(self.gap.1.max(self.gap.0)),
            seed: None,
        }
    }

    /// Look through the branch again; nothing is sent.
    fn replan(&mut self, shared: &Arc<Shared>) {
        self.plan = None;
        let (origin, branch, cfg) = (self.origin.clone(), self.branch.clone(), self.config());
        let work = shared.clone();
        self.planning.start(shared, "simulate-plan", move || {
            sim::plan(
                &recorded(&work, &origin, &branch),
                &cfg,
                &sim::target_scope(work.clone()),
            )
        });
    }

    fn start(&mut self, shared: &Arc<Shared>) {
        let Some(plan) = self.plan.clone() else {
            return;
        };
        let control = Arc::new(Control::new());
        let mut job = Job::default();
        let (cfg, work, held) = (self.config(), shared.clone(), control.clone());
        job.start(shared, "simulate-testing", move || {
            let send = sim::sender(work.clone());
            let in_scope = sim::target_scope(work.clone());
            let outcome = sim::run(&plan, &cfg, &send, &in_scope, &held);
            work.log(&format!("{LABEL}: {}", sim::summary(&outcome)));
            outcome
        });
        shared.log(&format!(
            "{LABEL} started on {}{}: up to {} requests",
            self.origin,
            self.branch,
            cfg_requests(self.max_requests)
        ));
        self.result = None;
        self.run = Some(Run {
            control,
            job,
            asked: cfg_requests(self.max_requests),
        });
    }
}

fn cfg_requests(asked: usize) -> usize {
    asked.min(sim::MAX_REQUESTS)
}

impl Drop for Dialog {
    /// Closing the window, or dropping it with the project, ends its run.
    fn drop(&mut self) {
        if let Some(run) = &self.run {
            run.control.stop();
        }
    }
}

/// Kept in the engagement state.
#[derive(Default)]
pub struct State {
    dialog: Option<Dialog>,
}

impl State {
    /// Open the window on the branch `branch` of `origin`. A run of an
    /// earlier window is stopped.
    pub fn open_for(&mut self, shared: &Arc<Shared>, origin: &str, branch: &str) {
        let defaults = Config::default();
        let mut dialog = Dialog {
            origin: origin.to_string(),
            branch: branch.to_string(),
            other_methods: false,
            max_requests: defaults.max_requests,
            gap: (defaults.min_gap.as_secs(), defaults.max_gap.as_secs()),
            planning: Job::default(),
            plan: None,
            run: None,
            result: None,
        };
        dialog.replan(shared);
        self.dialog = Some(dialog);
    }

    /// Whether a run is sending now.
    pub fn is_running(&self) -> bool {
        self.dialog.as_ref().is_some_and(|d| d.run.is_some())
    }
}

/// The requests recorded under the branch, as the site map has them.
fn recorded(shared: &Shared, origin: &str, branch: &str) -> Vec<Recorded> {
    // The site map's own test of what is under a branch.
    crate::site_index::site_entries(shared, |e| {
        crate::net::history_host_is(e, origin)
            && webprobe_core::sitemap_compare::path_in_branch(e.path(), branch)
    })
    .iter()
    .map(|e| Recorded {
        https: e.https(),
        host: e.host().to_string(),
        port: e.port(),
        request: e.req_raw.to_vec(),
    })
    .collect()
}

fn small(text: impl Into<String>) -> RichText {
    RichText::new(text).size(12.0).color(theme::ink_dim())
}

fn wrapped(ui: &mut Ui, text: impl Into<egui::WidgetText>) {
    ui.add(egui::Label::new(text).wrap());
}

/// What a run would send, and to which hosts.
fn plan_text(ui: &mut Ui, plan: &Plan) {
    if plan.candidates.is_empty() {
        let why = if plan.left_out.out_of_scope > 0 {
            "Nothing here can be used: the recorded requests of this branch are not in the Target scope. Add the site to the scope first (Target > Scope)."
        } else if plan.left_out.other_method > 0 {
            "Nothing here can be used: the recorded requests in scope use methods other than GET, HEAD and OPTIONS."
        } else {
            "Nothing here can be used: no recorded request of this branch has a parameter."
        };
        wrapped(ui, RichText::new(why).color(theme::warn()));
    } else {
        ui.label(RichText::new("It sends to:").strong());
        for (host, requests) in plan.hosts() {
            wrapped(
                ui,
                webprobe_core::util::plurals(format!(
                    "{host}   ({requests} recorded request(s) to pick from)"
                )),
            );
        }
        let methods: Vec<String> = (plan.methods().iter())
            .map(|(method, n)| format!("{method} {n}"))
            .collect();
        wrapped(ui, small(format!("By method: {}", methods.join(", "))));
    }
    let out = &plan.left_out;
    let mut left: Vec<String> = Vec::new();
    for (n, why) in [
        (out.out_of_scope, "not in the Target scope"),
        (
            out.other_method,
            "another method than GET, HEAD and OPTIONS",
        ),
        (out.no_parameter, "without a parameter"),
        (out.repeated, "the same as another"),
        (
            out.over_limit,
            "more different requests than a run picks from",
        ),
        (out.unreadable, "not readable as a request"),
    ] {
        if n > 0 {
            left.push(format!("{n} {why}"));
        }
    }
    if !left.is_empty() {
        wrapped(ui, small(format!("Left out: {}.", left.join("; "))));
    }
}

/// The window before a run and after one; true when Start was clicked.
fn form(ui: &mut Ui, d: &mut Dialog, shared: &Arc<Shared>) -> bool {
    wrapped(
        ui,
        "Sends requests that look like a tester trying things by hand: a recorded request of this branch, with the value of one of its parameters replaced by a common test input. One request at a time, at irregular intervals. It reads no answer and finds nothing by itself.",
    );
    ui.add_space(4.0);
    wrapped(ui, small(format!("Branch: {}{}", d.origin, d.branch)));
    let idle = d.run.is_none();
    let mut changed = false;
    ui.add_enabled_ui(idle, |ui| {
        ui.horizontal(|ui| {
            ui.label("Requests");
            ui.add(egui::DragValue::new(&mut d.max_requests).range(1..=sim::MAX_REQUESTS));
            ui.label("Seconds between two: from");
            ui.add(egui::DragValue::new(&mut d.gap.0).range(1..=600));
            ui.label("to");
            ui.add(egui::DragValue::new(&mut d.gap.1).range(1..=600));
        });
        changed = ui
            .checkbox(
                &mut d.other_methods,
                "Also use requests with other methods than GET, HEAD and OPTIONS",
            )
            .changed();
    });
    if d.other_methods {
        wrapped(
            ui,
            RichText::new(
                "A POST, PUT or DELETE request is sent again with one value replaced. It can change or delete what the recorded one changed or deleted.",
            )
            .color(theme::warn()),
        );
    }
    if changed {
        d.replan(shared);
    }
    ui.separator();
    match &d.plan {
        None => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Looking through the recorded requests");
            });
        }
        Some(plan) => plan_text(ui, plan),
    }
    wrapped(
        ui,
        small(format!("The inputs: {}", sim::PAYLOADS.join("   "))),
    );
    wrapped(
        ui,
        small(format!(
            "The scope is asked again before each request. The Logger lists what was sent with the source \"{}\".",
            sim::TOOL
        )),
    );
    let ready = idle && d.plan.as_ref().is_some_and(|p| !p.candidates.is_empty());
    ui.add_enabled(ready, egui::Button::new("Start")).clicked()
}

/// Draw the window. Called every frame from `engagement::windows`.
pub(crate) fn window(app: &mut crate::App, ctx: &egui::Context) {
    let Some(d) = app.eng.simulate.dialog.as_mut() else {
        return;
    };
    if let Some(plan) = d.planning.take() {
        d.plan = Some(plan);
    }
    if let Some(outcome) = d.run.as_mut().and_then(|run| run.job.take()) {
        d.result = Some(outcome);
        d.run = None;
    }
    let mut open = true;
    let mut begin = false;
    crate::dialog::window(LABEL)
        .id(egui::Id::unique("simulate_testing"))
        .default_pos(theme::window_pos(ctx))
        .default_width(600.0)
        .show_dialog(ctx, &mut open, |ui| {
            begin = form(ui, d, &app.shared);
            if let Some(run) = &d.run {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(format!(
                        "Running: {} of {} sent",
                        run.control.sent() + run.control.failed(),
                        run.asked
                    ));
                    if ui.button("Stop").clicked() {
                        run.control.stop();
                    }
                });
                let last = run.control.last();
                if !last.is_empty() {
                    wrapped(ui, small(format!("Last: {last}")));
                }
            }
            if let Some(outcome) = &d.result {
                wrapped(ui, sim::summary(outcome));
            }
        });
    if begin {
        d.start(&app.shared);
    }
    if d.run.is_some() {
        ctx.request_repaint_after(Duration::from_millis(250));
    }
    if !open {
        // Dropping the window stops its run.
        app.eng.simulate.dialog = None;
    }
}

#[cfg(test)]
#[path = "simulate_ui_tests.rs"]
mod tests;
