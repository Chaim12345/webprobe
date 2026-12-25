//! The "Sensitive data" window: the project's list of regular expressions,
//! a run of it over the history, the switch that runs it over new traffic,
//! and what it found. Opened from the site map's Engagement tools. The
//! rules and the runs are `webprobe_core::sensitive`.
//!
//! Nothing here compiles or runs a pattern on the thread that draws: a
//! changed list is checked by a background job, and a run is one too, so a
//! slow or oversized pattern costs the window nothing.

use std::sync::Arc;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::sensitive::{
    self, Match, Part, ProjectSensitive, Rule, RuleError, RunControl, RunSummary, SEVERITIES,
};

use crate::background_job::Job;
use crate::dialog::WindowExt as _;
use crate::net::Shared;
use crate::theme;

/// The rule being typed.
#[derive(Clone, Default)]
struct Draft {
    /// The rule of the list it changes; `None` for a new one.
    index: Option<usize>,
    rule: Rule,
}

/// A run over the history in flight.
struct Running {
    control: Arc<RunControl>,
    job: Job<RunSummary>,
}

/// Kept in the engagement state.
#[derive(Default)]
pub struct State {
    open: bool,
    /// 0: what was found; 1: the rules.
    tab: usize,
    /// The site and branch a run reads; `None`: everything.
    branch: Option<(String, String)>,
    run: Option<Running>,
    last: Option<RunSummary>,
    /// Show the finds in full.
    reveal: bool,
    draft: Draft,
    /// A changed list being checked and kept.
    saving: Job<Result<(), RuleError>>,
    note: String,
    file: String,
}

impl State {
    /// Open the window; a run from it reads `branch` of `origin`.
    pub fn open_for(&mut self, origin: &str, branch: &str) {
        self.open = true;
        self.tab = 0;
        self.branch = (!origin.is_empty()).then(|| (origin.to_string(), branch.to_string()));
    }

    /// Start a run over the history, or over the branch the window was
    /// opened on.
    fn start_run(&mut self, shared: &Arc<Shared>) {
        let control = Arc::new(RunControl::default());
        let mut job = Job::default();
        let (shared2, control2, branch) = (shared.clone(), control.clone(), self.branch.clone());
        job.start(shared, "sensitive-run", move || match &branch {
            None => sensitive::run_history(&shared2, &control2),
            Some((origin, branch)) => {
                let wanted = |https: bool, host: &str, port: u16, path: &str| {
                    let scheme = if https { "https" } else { "http" };
                    let default = if https { 443 } else { 80 };
                    let here = origin.eq_ignore_ascii_case(&format!("{scheme}://{host}"))
                        && port == default
                        || origin.eq_ignore_ascii_case(&format!("{scheme}://{host}:{port}"));
                    here && path.starts_with(branch.as_str())
                };
                sensitive::run_history_with(&shared2, &wanted, &control2)
            }
        });
        self.last = None;
        self.run = Some(Running { control, job });
    }

    /// Check and keep `rules` in the background.
    fn save(&mut self, shared: &Arc<Shared>, rules: Vec<Rule>) {
        let shared2 = shared.clone();
        self.note = "Checking the patterns".into();
        self.saving.start(shared, "sensitive-rules", move || {
            let kept = sensitive::set_rules(&shared2, rules);
            if kept.is_ok() {
                sensitive::follow_new_traffic(&shared2);
            }
            kept
        });
    }

    /// Take what the background jobs came to.
    fn poll(&mut self) {
        if let Some(run) = &mut self.run
            && let Some(summary) = run.job.take()
        {
            self.last = Some(summary);
            self.run = None;
        } else if self.run.as_ref().is_some_and(|r| !r.job.is_running()) {
            self.run = None;
        }
        if let Some(result) = self.saving.take() {
            self.note = match result {
                Ok(()) => "Saved.".into(),
                Err(e) => format!("Not saved: {e}."),
            };
        }
    }
}

fn switches(ui: &mut Ui, shared: &Arc<Shared>, section: &ProjectSensitive) {
    let mut now = (section.live, section.in_scope_only, !section.no_issues);
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(&mut now.0, "Run on new traffic");
        ui.checkbox(&mut now.1, "Only what is in the Target scope");
        ui.checkbox(&mut now.2, "Record finds as issues");
    });
    if now != (section.live, section.in_scope_only, !section.no_issues) {
        sensitive::store(shared).update(|s| {
            s.live = now.0;
            s.in_scope_only = now.1;
            s.no_issues = !now.2;
        });
        sensitive::follow_new_traffic(shared);
    }
}

/// The run row and the list of what was found.
fn finds(ui: &mut Ui, st: &mut State, shared: &Arc<Shared>, section: &ProjectSensitive) {
    switches(ui, shared, section);
    ui.horizontal(|ui| {
        let label = match &st.branch {
            Some((origin, branch)) => format!("Run over {origin}{branch}"),
            None => "Run over the history".to_string(),
        };
        if ui
            .add_enabled(st.run.is_none(), egui::Button::new(label))
            .clicked()
        {
            st.start_run(shared);
        }
        if st.branch.is_some() && ui.button("All sites").clicked() {
            st.branch = None;
        }
        if let Some(run) = &st.run {
            use std::sync::atomic::Ordering;
            ui.spinner();
            ui.label(webprobe_core::util::plurals(format!(
                "{} of {} exchange(s), {} new find(s)",
                run.control.done.load(Ordering::SeqCst),
                run.control.total.load(Ordering::SeqCst),
                run.control.found.load(Ordering::SeqCst),
            )));
            if ui.button("Stop").clicked() {
                run.control.stop.store(true, Ordering::SeqCst);
            }
        }
    });
    if let Some(summary) = &st.last {
        ui.add(egui::Label::new(summary.sentence()).wrap());
    }
    for (name, why) in sensitive::left_out_live(shared) {
        ui.label(
            RichText::new(format!("On new traffic, rule \"{name}\" is {why}."))
                .color(theme::warn()),
        );
    }
    ui.separator();
    let (list, total) = sensitive::matches(shared);
    ui.horizontal(|ui| {
        let mut count = webprobe_core::util::plurals(format!("{total} find(s)"));
        if total > list.len() {
            count.push_str(&format!(", the first {} listed", list.len()));
        }
        ui.label(RichText::new(count).strong());
        ui.checkbox(&mut st.reveal, "Show the finds in full");
        if ui
            .add_enabled(!list.is_empty(), egui::Button::new("Copy list"))
            .clicked()
        {
            ui.ctx().copy_text(list_text(&list, st.reveal));
        }
        if ui
            .add_enabled(
                total > 0 && st.run.is_none(),
                egui::Button::new("Clear list"),
            )
            .on_hover_text("The recorded issues stay.")
            .clicked()
        {
            sensitive::clear(shared);
        }
    });
    let row = ui.spacing().interact_size.y;
    egui::ScrollArea::vertical()
        .id_salt("sensitive_finds")
        .max_height(320.0)
        .auto_shrink([false, true])
        .show_rows(ui, row, list.len(), |ui, range| {
            for m in &list[range] {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&m.rule).strong());
                    ui.label(RichText::new(shown(m, st.reveal)).monospace());
                    ui.label(RichText::new(m.part.label()).color(theme::ink_dim()));
                    ui.add(
                        egui::Label::new(RichText::new(&m.url).color(theme::ink_dim())).truncate(),
                    );
                });
            }
        });
}

fn shown(m: &Match, reveal: bool) -> String {
    if reveal {
        m.value.clone()
    } else {
        sensitive::hidden(&m.value)
    }
}

fn list_text(list: &[Match], reveal: bool) -> String {
    list.iter()
        .map(|m| {
            format!(
                "{}\t{}\t{}\t{}",
                m.rule,
                m.url,
                m.part.label(),
                shown(m, reveal)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The rule list and the fields that change it.
fn rules(ui: &mut Ui, st: &mut State, shared: &Arc<Shared>, section: &ProjectSensitive) {
    let list = section.rules().into_owned();
    let busy = st.saving.is_running();
    if section.rules.is_none() {
        ui.label(
            RichText::new(
                "The built-in list. It becomes this project's own with the first change.",
            )
            .color(theme::ink_dim()),
        );
    }
    let mut change: Option<Vec<Rule>> = None;
    let row = ui.spacing().interact_size.y;
    ui.add_enabled_ui(!busy, |ui| {
        egui::ScrollArea::vertical()
            .id_salt("sensitive_rules")
            .max_height(220.0)
            .auto_shrink([false, true])
            .show_rows(ui, row, list.len(), |ui, range| {
                for i in range {
                    let rule = &list[i];
                    ui.horizontal(|ui| {
                        let mut on = rule.enabled;
                        if ui.checkbox(&mut on, "").changed() {
                            let mut new = list.clone();
                            new[i].enabled = on;
                            change = Some(new);
                        }
                        let picked = st.draft.index == Some(i);
                        if ui.selectable_label(picked, &rule.name).clicked() {
                            st.draft = Draft {
                                index: Some(i),
                                rule: rule.clone(),
                            };
                            st.note.clear();
                        }
                        ui.add(
                            egui::Label::new(
                                RichText::new(&rule.pattern)
                                    .monospace()
                                    .color(theme::ink_dim()),
                            )
                            .truncate(),
                        );
                    });
                }
            });
        ui.separator();
        let d = &mut st.draft.rule;
        ui.horizontal(|ui| {
            ui.label("Name");
            let out = ui.add(
                egui::TextEdit::singleline(&mut d.name)
                    .id_salt("sensitive_name")
                    .desired_width(260.0),
            );
            out.widget_info(|| {
                egui::WidgetInfo::labeled(egui::accesskit::Role::TextInput, true, "Name")
            });
            egui::ComboBox::from_id_salt("sensitive_severity")
                .selected_text(d.severity.as_str())
                .show_ui(ui, |ui| {
                    for sev in SEVERITIES {
                        ui.selectable_value(&mut d.severity, sev.to_string(), sev);
                    }
                });
        });
        ui.label("Regular expression (its first group, or else the whole match, is the find)");
        let out = ui.add(
            egui::TextEdit::multiline(&mut d.pattern)
                .id_salt("sensitive_pattern")
                .code_editor()
                .desired_width(f32::INFINITY)
                .desired_rows(2),
        );
        out.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::accesskit::Role::MultilineTextInput,
                true,
                "Regular expression",
            )
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("Reads");
            for part in Part::ALL {
                ui.checkbox(d.sections.flag(part), part.label());
            }
        });
        ui.checkbox(&mut d.mask_in_reports, "Hide what it finds in reports");
        ui.horizontal(|ui| {
            if ui.button("Add as a new rule").clicked() {
                let mut new = list.clone();
                new.push(st.draft.rule.clone());
                st.draft.index = Some(new.len() - 1);
                change = Some(new);
            }
            let at = st.draft.index.filter(|i| *i < list.len());
            if ui
                .add_enabled(at.is_some(), egui::Button::new("Save changes"))
                .clicked()
                && let Some(i) = at
            {
                let mut new = list.clone();
                new[i] = st.draft.rule.clone();
                change = Some(new);
            }
            if ui
                .add_enabled(at.is_some(), egui::Button::new("Remove"))
                .clicked()
                && let Some(i) = at
            {
                let mut new = list.clone();
                new.remove(i);
                st.draft = Draft::default();
                change = Some(new);
            }
            if ui
                .add_enabled(
                    section.rules.is_some(),
                    egui::Button::new("Back to the built-in list"),
                )
                .clicked()
            {
                sensitive::store(shared).update(|s| s.rules = None);
                st.draft = Draft::default();
                st.note = "The built-in list is in force.".into();
            }
        });
        ui.horizontal(|ui| {
            crate::file_chooser::path_field(
                ui,
                "sensitive_rules_file",
                &mut st.file,
                "A rule list: JSON, or lines of name<TAB>pattern",
                300.0,
                crate::file_chooser::Mode::Open,
            );
            let named = !st.file.trim().is_empty();
            if ui
                .add_enabled(named, egui::Button::new("Import"))
                .on_hover_text("The file's rules take the list's place.")
                .clicked()
            {
                // Read here, checked in the background: a file is small,
                // its patterns may not be.
                match webprobe_core::util::read_text_file_capped(
                    std::path::Path::new(st.file.trim()),
                    4 << 20,
                ) {
                    Ok(text) => {
                        let shared2 = shared.clone();
                        st.note = "Checking the patterns".into();
                        st.saving.start(shared, "sensitive-import", move || {
                            let rules = sensitive::parse_rules(&text)?;
                            sensitive::set_rules(&shared2, rules)
                        });
                    }
                    Err(e) => st.note = format!("Not read: {e}."),
                }
            }
            if ui.add_enabled(named, egui::Button::new("Export")).clicked() {
                let text = serde_json::to_string_pretty(&list).unwrap_or_default();
                st.note = match std::fs::write(st.file.trim(), text) {
                    Ok(()) => format!("Written to {}.", st.file.trim()),
                    Err(e) => format!("Not written: {e}."),
                };
            }
        });
    });
    if let Some(new) = change {
        st.save(shared, new);
    }
    ui.horizontal(|ui| {
        if busy {
            ui.spinner();
        }
        if !st.note.is_empty() {
            ui.add(egui::Label::new(RichText::new(&st.note).color(theme::ink_dim())).wrap());
        }
    });
}

/// Draw the window. Called every frame from `engagement::windows`.
pub(crate) fn window(app: &mut crate::App, ctx: &egui::Context) {
    let st = &mut app.eng.sensitive;
    if !st.open {
        return;
    }
    st.poll();
    let shared = app.shared.clone();
    let section = sensitive::current(&shared);
    let mut open = true;
    crate::dialog::window("Sensitive data")
        .id(egui::Id::unique("sensitive_data"))
        .default_pos(theme::window_pos(ctx))
        .default_width(720.0)
        .show_dialog(ctx, &mut open, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut st.tab, 0, "Finds");
                ui.selectable_value(
                    &mut st.tab,
                    1,
                    webprobe_core::util::plurals(format!("{} rule(s)", section.rules().len())),
                );
            });
            ui.separator();
            if st.tab == 0 {
                finds(ui, st, &shared, &section);
            } else {
                rules(ui, st, &shared, &section);
            }
        });
    if st.run.is_some() || st.saving.is_running() || section.live {
        ctx.request_repaint_after(std::time::Duration::from_millis(300));
    }
    st.open = open;
}

#[cfg(test)]
#[path = "sensitive_ui_tests.rs"]
mod tests;
