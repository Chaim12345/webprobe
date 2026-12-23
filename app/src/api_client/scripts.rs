//! The builder's Scripts section and what the response view says about the
//! scripts of a send.

use eframe::egui::{self, RichText, Ui};
use webprobe_core::api_client::{HandReport, Kept};
use webprobe_core::api_workbench::TestOutcome;

use crate::theme;

use super::tabs::RequestTab;

const PRE_HINT: &str = "pm.environment.set(\"ts\", Date.now());";
const POST_HINT: &str = "pm.test(\"ok\", () => pm.response.to.have.status(200));";

/// Script hosts as typed, one by one.
pub fn host_list(typed: &str) -> Vec<String> {
    typed
        .split([',', ' '])
        .filter(|h| !h.is_empty())
        .map(str::to_string)
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tone {
    Good,
    Bad,
    Warn,
    Plain,
    Dim,
}

/// A report as the rows of the Tests section, made once.
pub struct Report {
    rows: Vec<(Tone, String)>,
    /// The section's tab: "Tests (1/2)".
    pub label: String,
    /// Shown beside the status: why a script ended early.
    pub banner: Option<String>,
    /// Why nothing went out.
    pub not_sent: Option<String>,
    /// What the rows hold, for the history's bound.
    pub bytes: usize,
}

/// One row each, however a script broke its text.
fn push(rows: &mut Vec<(Tone, String)>, tone: Tone, text: &str) {
    rows.push((tone, text.replace(['\r', '\n'], " ")));
}

impl Report {
    pub fn new(report: HandReport) -> Report {
        let mut rows = Vec::new();
        if let Some(why) = &report.not_sent {
            push(&mut rows, Tone::Bad, why);
        }
        for why in &report.stopped {
            push(&mut rows, Tone::Bad, &format!("Ended early: {why}"));
        }
        let banner = report
            .stopped
            .first()
            .map(|why| format!("Ended early: {why}").replace(['\r', '\n'], " "));
        let mut passed = 0;
        for test in &report.tests {
            let (tone, line) = match &test.outcome {
                TestOutcome::Passed => {
                    passed += 1;
                    (Tone::Good, format!("PASS  {}", test.name))
                }
                TestOutcome::Failed(why) => (Tone::Bad, format!("FAIL  {}: {why}", test.name)),
                TestOutcome::NotRun(why) => (Tone::Warn, format!("NOT RUN  {}: {why}", test.name)),
            };
            push(&mut rows, tone, &line);
        }
        for note in &report.notes {
            push(&mut rows, Tone::Warn, note);
        }
        for line in &report.console {
            push(&mut rows, Tone::Plain, &format!("console: {line}"));
        }
        if !report.variables.is_empty() {
            let kept = match &report.kept {
                Kept::Environment(name) => format!("applied to the environment {name}"),
                Kept::Session => {
                    "kept for this session only: choose an environment to keep it".to_string()
                }
                Kept::NotApplied => "not applied: the send was stopped".to_string(),
            };
            push(
                &mut rows,
                Tone::Dim,
                &format!("Variables set by the scripts, {kept}"),
            );
            for var in &report.variables {
                let line = match &var.value {
                    Some(value) => format!("{} = {value}", var.name),
                    None => format!("{} removed", var.name),
                };
                push(&mut rows, Tone::Plain, &line);
            }
        }
        if rows.is_empty() {
            push(
                &mut rows,
                Tone::Dim,
                "The scripts ran and reported nothing.",
            );
        }
        let label = match report.tests.len() {
            0 => "Tests".to_string(),
            n => format!("Tests ({passed}/{n})"),
        };
        let bytes = rows.iter().map(|(_, text)| text.len()).sum();
        Report {
            rows,
            label,
            banner,
            not_sent: report.not_sent,
            bytes,
        }
    }

    /// For a send cancelled before its response.
    pub fn cancelled() -> Report {
        let why = "The scripts were stopped by Stop. What they set was not applied.";
        Report {
            rows: vec![(Tone::Bad, why.to_string())],
            label: "Tests".to_string(),
            banner: Some(why.to_string()),
            not_sent: None,
            bytes: why.len(),
        }
    }
}

/// The Tests section: only the rows in view are laid out.
pub fn show_report(report: &Report, id: &str, ui: &mut Ui) {
    let height = ui.text_style_height(&egui::TextStyle::Body);
    egui::ScrollArea::both()
        .id_salt(("api_tests", id))
        .auto_shrink([false, false])
        .show_rows(ui, height, report.rows.len(), |ui, range| {
            for (tone, text) in &report.rows[range] {
                let ink = match tone {
                    Tone::Good => theme::good(),
                    Tone::Bad => theme::bad(),
                    Tone::Warn => theme::warn(),
                    Tone::Plain => theme::ink(),
                    Tone::Dim => theme::ink_dim(),
                };
                ui.add(egui::Label::new(RichText::new(text.as_str()).color(ink)).extend());
            }
        });
}

/// A titled script editor.
fn editor(ui: &mut Ui, id: egui::Id, label: &str, hint: &str, text: &mut String) -> egui::Response {
    ui.label(RichText::new(label).size(12.5).color(theme::ink_dim()));
    ui.add(
        egui::TextEdit::multiline(text)
            .id(id)
            .code_editor()
            .hint_text(hint)
            .desired_rows(5)
            .desired_width(f32::INFINITY),
    )
}

/// The two editors of one level, their ids told apart by `of`.
pub fn editors(
    ui: &mut Ui,
    of: &str,
    pre: &mut String,
    post: &mut String,
) -> (egui::Response, egui::Response) {
    let pre = editor(
        ui,
        egui::Id::unique(("api_pre_script", of)),
        "Pre-request",
        PRE_HINT,
        pre,
    );
    let post = editor(
        ui,
        egui::Id::unique(("api_post_script", of)),
        "Post-response",
        POST_HINT,
        post,
    );
    (pre, post)
}

/// The builder's Scripts section for the request of `tab`.
pub fn request_section(tab: &mut RequestTab, hosts: &mut String, ui: &mut Ui) {
    let has = tab.has_scripts();
    let mut run = !tab.skip_scripts;
    if ui
        .add_enabled(has, egui::Checkbox::new(&mut run, "Run scripts on Send"))
        .changed()
    {
        tab.skip_scripts = !run;
    }
    let (pre, post) = editors(
        ui,
        &tab.id,
        &mut tab.draft.pre_request_script,
        &mut tab.draft.post_response_script,
    );
    if pre.changed() || post.changed() {
        tab.edited();
    }
    ui.horizontal(|ui| {
        ui.label("Script hosts");
        ui.add(
            egui::TextEdit::singleline(hosts)
                .hint_text("hosts pm.sendRequest may also reach")
                .desired_width(320.0),
        );
    });
    ui.label(
        RichText::new(
            "The collection's and folders' scripts run before these, in that order, \
             on Send and in the Runner.",
        )
        .size(12.0)
        .color(theme::ink_dim()),
    );
}
