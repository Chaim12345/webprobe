//! Match-and-replace rules table.
//!
//! Widget labels and tooltips follow the Burp Suite rule editor:
//! "Direction", "Match:", "Replace:", "Comment:", and "Regex match"
//! tooltip. Each list offers the scopes of its own side (`MrScope::for_side`).

use crate::dialog::WindowExt as _;
use eframe::egui;

use crate::rules::{MrRule, MrScope, RuleEdit, apply_rules, edit_rules};
use crate::theme;
use crate::widgets::{RowAct, RowMenu};

/// Edit one list of match-and-replace rules. `request_side` controls the
/// heading, the default scope that new rules get, and the add button label.
pub fn rules_editor(ui: &mut egui::Ui, rules: &mut Vec<MrRule>, request_side: bool) {
    let title = if request_side {
        "Request rules"
    } else {
        "Response rules"
    };
    ui.label(grey(title, 12.5));

    if rules.is_empty() {
        ui.label(grey("(no rules)", 12.0));
    }

    let count = rules.len();
    let dialog_id = egui::Id::unique(("mr_rule_dialog", request_side));
    let mut open: Option<RuleDialog> = None;
    let mut menu = RowMenu::new(("mr_rules", request_side));
    egui::ScrollArea::horizontal().id_salt(("mr_scroll", request_side)).show(ui, |scroll_ui| {
        egui::Grid::new(("mr_rules", request_side))
            .striped(crate::ui_prefs::striped())
            .num_columns(8)
            .show(scroll_ui, |grid_ui| {
                for text in [
                    "On",
                    "Direction",
                    "Match / regex",
                    "",
                    "Replace",
                    "Comment",
                    "Regex",
                    "",
                ] {
                    if text.is_empty() {
                        grid_ui.label("");
                    } else {
                        grid_ui.label(grey(text, 11.0));
                    }
                }
                grid_ui.end_row();

                let mut edit: Option<RuleEdit> = None;

                for (index, rule) in rules.iter_mut().enumerate() {
                    // #1671: each widget is its own grid cell, so the header
                    // labels sit over their columns (a push_id scope put the
                    // whole row in the first cell and pushed the headers off
                    // to the right). The text fields carry `request_side` and
                    // the index in their ids: both sections render index 0.
                    {
                        let row_ui = &mut *grid_ui;
                        row_ui
                            .checkbox(&mut rule.enabled, "")
                            .on_hover_text("Enable or disable this rule");

                        egui::ComboBox::from_id_salt(("mr_scope", request_side, index))
                            .width(145.0)
                            .selected_text(rule.scope.label())
                            .show_ui(row_ui, |combo_ui| {
                                for scope in MrScope::for_side(request_side) {
                                    combo_ui.selectable_value(
                                        &mut rule.scope,
                                        scope,
                                        scope.label(),
                                    );
                                }
                            });

                        if let Some(script) = &rule.script {
                            let lines = script.lines().count();
                            row_ui.label(grey(format!("Script ({lines} line{})", if lines == 1 { "" } else { "s" }), 12.0));
                            row_ui.label("");
                            row_ui.label("");
                            row_ui.add_sized(
                                [160.0, row_ui.spacing().interact_size.y],
                                egui::TextEdit::singleline(&mut rule.comment)
                                    .id_salt(("mr_comment", request_side, index))
                                    .desired_width(160.0)
                                    .hint_text("Comment")
                                    .font(egui::TextStyle::Monospace),
                            );
                            if script_state(row_ui, webprobe_core::mr_script::failure(script)) {
                                webprobe_core::mr_script::retry(script);
                            }
                        } else {
                        row_ui.add_sized(
                            [200.0, row_ui.spacing().interact_size.y],
                            egui::TextEdit::singleline(&mut rule.match_)
                                .id_salt(("mr_match", request_side, index))
                                .desired_width(200.0)
                                .hint_text("Regex / text to match")
                                .font(egui::TextStyle::Monospace),
                        );

                        row_ui.label(
                            egui::RichText::new("→").color(theme::accent()),
                        );

                        row_ui.add_sized(
                            [160.0, row_ui.spacing().interact_size.y],
                            egui::TextEdit::singleline(&mut rule.replacement)
                                .id_salt(("mr_replace", request_side, index))
                                .desired_width(160.0)
                                .hint_text("Replacement (empty match on a header scope adds it as a header)")
                                .font(egui::TextStyle::Monospace),
                        );

                        row_ui.add_sized(
                            [160.0, row_ui.spacing().interact_size.y],
                            egui::TextEdit::singleline(&mut rule.comment)
                                .id_salt(("mr_comment", request_side, index))
                                .desired_width(160.0)
                                .hint_text("Comment")
                                .font(egui::TextStyle::Monospace),
                        );

                        row_ui.horizontal(|regex_ui| {
                            regex_ui
                                .checkbox(
                                    &mut rule.is_regex,
                                    egui::RichText::new("Regex").size(12.0),
                                )
                                .on_hover_text(
                                    "Select to use regular expression matching. \
                                     Deselect to make matches literal.",
                                );
                            if rule.is_regex
                                && !rule.match_.is_empty()
                                && !rule.pattern_is_valid()
                            {
                                regex_ui
                                    .label(
                                        egui::RichText::new("invalid regex")
                                            .size(12.0)
                                            .color(crate::theme::bad()),
                                    );
                            }
                        });
                        }

                        row_ui.horizontal(|actions_ui| {
                            if actions_ui
                                .add_enabled(index > 0, egui::Button::new("↑"))
                                .on_hover_text("Move this rule up")
                                .clicked()
                            {
                                edit = Some(RuleEdit::MoveUp(index));
                            }
                            if actions_ui
                                .add_enabled(index + 1 < count, egui::Button::new("↓"))
                                .on_hover_text("Move this rule down")
                                .clicked()
                            {
                                edit = Some(RuleEdit::MoveDown(index));
                            }
                            if actions_ui
                                .button("Edit")
                                .on_hover_text("Edit this rule in the rule dialog, with a test pane")
                                .clicked()
                            {
                                open = Some(RuleDialog::edit(index, rule, request_side));
                            }
                            if actions_ui
                                .button("Remove")
                                .on_hover_text("Delete this rule")
                                .clicked()
                            {
                                edit = Some(RuleEdit::Remove(index));
                            }
                        });
                    }
                    menu.row(grid_ui, index, || {
                        [&*rule.match_, &rule.replacement, &rule.comment].join("\t")
                    });
                    grid_ui.end_row();
                }

                if let Some(e) = edit {
                    edit_rules(rules, e, request_side);
                }
            });
    });
    if let Some(chosen) = menu.show(ui, rules.len(), RowAct::RULES) {
        chosen.apply(rules, |r| r.enabled = !r.enabled);
    }

    ui.add_space(4.0);
    let add_label = if request_side {
        "+ request rule"
    } else {
        "+ response rule"
    };
    if ui
        .button(add_label)
        .on_hover_text("Add an empty rule, switched off until you tick it")
        .clicked()
    {
        edit_rules(rules, RuleEdit::Add, request_side);
        if let Some(added) = rules.last_mut() {
            added.enabled = false;
        }
    }
    ui.horizontal(|row| {
        if row
            .button("Add…")
            .on_hover_text("Open the rule dialog to add a rule and test it on a sample message")
            .clicked()
        {
            open = Some(RuleDialog::add(request_side));
        }
    });
    if let Some(d) = open {
        ui.data_mut(|m| m.insert_temp(dialog_id, d));
    }
    rule_dialog(ui.ctx(), dialog_id, rules);
}

/// A Script-mode rule's cell under "Regex": `error` when its script did not
/// start, with a button to try again (#1859). True when that is pressed.
fn script_state(ui: &mut egui::Ui, error: Option<webprobe_core::mr_script::ScriptError>) -> bool {
    let Some(error) = error else {
        ui.label(grey("Edit to change", 11.0));
        return false;
    };
    ui.horizontal(|cell| {
        cell.label(
            egui::RichText::new("did not start")
                .size(12.0)
                .color(theme::bad()),
        )
        .on_hover_text(error.to_string());
        cell.button("Retry")
            .on_hover_text("Start the script again at the next message")
            .clicked()
    })
    .inner
}

fn grey(text: impl Into<String>, size: f32) -> egui::RichText {
    egui::RichText::new(text).size(size).color(theme::ink_dim())
}

/// The Add / Edit rule dialog (#938): Type, Match, Replace, Regex and
/// Comment, an editable sample message, and a Test button that runs the
/// draft through the same rule engine the proxy uses ([`apply_rules`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleDialog {
    /// `None` adds a rule; `Some(i)` replaces rule `i`.
    pub index: Option<usize>,
    pub draft: MrRule,
    pub request_side: bool,
    pub sample: String,
    /// The sample after the last Test, shown in the test pane.
    pub tested: Option<String>,
    /// Why the last Test changed nothing: a conversion tag of the
    /// replacement that cannot be used.
    pub tag_problem: Option<String>,
    /// #1191 Script mode: "I trust this Java code" is ticked.
    pub trusted: bool,
    /// The Java compiler's messages from the last Compile.
    pub compile_errors: Option<String>,
}

/// What the dialog's worker came to: a test's text, or a script and its
/// compilation errors (none: "").
enum Done {
    Tested(String),
    Compiled(String, String),
}

/// The dialog's worker. The dialog itself is copied every frame.
#[derive(Clone, Default)]
struct Worker(std::sync::Arc<webprobe_core::sync::Mutex<crate::background_job::Job<Done>>>);

impl Worker {
    fn id(dialog: egui::Id) -> egui::Id {
        dialog.with("worker")
    }

    fn of(ctx: &egui::Context, dialog: egui::Id) -> Self {
        ctx.data_mut(|m| m.get_temp_mut_or_default::<Self>(Self::id(dialog)).clone())
    }

    fn is_running(&self) -> bool {
        self.0.lock().is_running()
    }

    fn start(&self, ctx: &egui::Context, work: impl FnOnce() -> Done + Send + 'static) {
        self.0.lock().start(ctx, "rule-script", work);
    }

    /// Compile the script without running it (Burp's Compilation errors
    /// panel). Runs the Java compiler, never the script.
    fn compile(&self, ctx: &egui::Context, script: String) {
        self.start(ctx, move || {
            let errors = match webprobe_core::mr_script::compile_check(&script) {
                Ok(()) => String::new(),
                Err(e) => e.to_string(),
            };
            Done::Compiled(script, errors)
        });
    }
}

/// The starting script of a new Script-mode rule.
fn script_template(request_side: bool) -> String {
    if request_side {
        "return requestResponse.request();".into()
    } else {
        "return requestResponse.response();".into()
    }
}

const SAMPLE_REQUEST: &str = "GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n";
const SAMPLE_RESPONSE: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n<html></html>";

impl RuleDialog {
    pub fn add(request_side: bool) -> Self {
        Self::with(None, MrRule::default_for(request_side), request_side)
    }

    pub fn edit(index: usize, rule: &MrRule, request_side: bool) -> Self {
        Self::with(Some(index), rule.clone(), request_side)
    }

    fn with(index: Option<usize>, draft: MrRule, request_side: bool) -> Self {
        let sample = if request_side {
            SAMPLE_REQUEST
        } else {
            SAMPLE_RESPONSE
        };
        Self {
            index,
            draft,
            request_side,
            sample: sample.replace("\r\n", "\n"),
            tested: None,
            tag_problem: None,
            trusted: false,
            compile_errors: None,
        }
    }

    /// Why the draft cannot be saved, if it cannot.
    pub fn problem(&self) -> Option<&'static str> {
        if let Some(script) = &self.draft.script {
            if script.trim().is_empty() {
                return Some("Write the script first.");
            }
            if !self.trusted {
                return Some(
                    "Tick \"I trust this Java code\" to add a script: it runs on every message.",
                );
            }
            return None;
        }
        if !self.draft.pattern_is_valid() {
            Some("The match expression is not a valid regular expression.")
        } else {
            None
        }
    }

    /// Run the draft (enabled, on its own) over the sample. The sample is
    /// edited with plain line breaks; the engine sees CRLF, as on the wire.
    /// A script is compiled first, which takes seconds: the dialog does that
    /// on a worker.
    pub fn test(&mut self) {
        self.take(Done::Tested(self.test_result(None).0));
    }

    /// [`test`](Self::test) as the proxy of `session` applies the rule: with
    /// its conversion tags expanded when that is switched on for the rules.
    pub fn test_in(&mut self, session: &webprobe_core::net::Shared) {
        let (text, problem) = self.test_result(Some(session));
        self.tested = Some(text);
        self.tag_problem = problem;
    }

    /// The sample after the rule, and why a conversion tag kept the rule
    /// from changing it.
    fn test_result(
        &self,
        session: Option<&webprobe_core::net::Shared>,
    ) -> (String, Option<String>) {
        let mut problem = None;
        let mut rule = self.draft.clone();
        rule.enabled = true;
        let wire = self.sample.replace("\r\n", "\n").replace('\n', "\r\n");
        let out = if let Some(script) = &rule.script {
            // A script runs only once trusted, as it will in the proxy.
            if !self.trusted {
                return (
                    "Tick \"I trust this Java code\" to run the script.".into(),
                    None,
                );
            }
            if let Err(e) = webprobe_core::mr_script::trust(script) {
                return (format!("The trust could not be saved: {e}"), None);
            }
            // Test is a try again for a script that did not start.
            webprobe_core::mr_script::retry(script);
            let request = SAMPLE_REQUEST.to_string();
            let ctx = crate::rules::MessageContext {
                host: "example.com",
                port: 80,
                secure: false,
                request: (!self.request_side).then_some(request.as_bytes()),
            };
            crate::rules::CompiledMrRules::new(vec![rule]).apply_in(wire.as_bytes(), &ctx)
        } else if let Some(tags) = session
            .filter(|_| self.request_side)
            .and_then(webprobe_core::conversion_tags::rule_tags)
        {
            let tags = tags.for_a_try();
            let ctx = crate::rules::MessageContext {
                host: "example.com",
                port: 80,
                secure: false,
                request: None,
            };
            let out = crate::rules::CompiledMrRules::new(vec![rule]).apply_made(
                wire.as_bytes(),
                &ctx,
                Some(&tags),
            );
            problem = tags.problem();
            out
        } else {
            apply_rules(wire.as_bytes(), std::slice::from_ref(&rule))
        };
        let text = String::from_utf8_lossy(&out).replace("\r\n", "\n");
        (text, problem)
    }

    /// Show what the worker of the dialog came to.
    fn take(&mut self, done: Done) {
        match done {
            Done::Tested(text) => {
                self.tested = Some(text);
                self.tag_problem = None;
            }
            // Not of a script edited since.
            Done::Compiled(script, errors) if self.draft.script.as_ref() == Some(&script) => {
                self.compile_errors = Some(errors);
            }
            Done::Compiled(..) => {}
        }
    }

    /// Store the draft in `rules`. Refuses an invalid regex.
    pub fn save(&self, rules: &mut Vec<MrRule>) -> Result<(), &'static str> {
        if let Some(problem) = self.problem() {
            return Err(problem);
        }
        if let Some(script) = &self.draft.script {
            webprobe_core::mr_script::trust(script)
                .map_err(|_| "The trust for this script could not be saved.")?;
        }
        match self.index {
            Some(i) if i < rules.len() => rules[i] = self.draft.clone(),
            Some(_) => return Err("The rule being edited no longer exists."),
            None => rules.push(self.draft.clone()),
        }
        Ok(())
    }
}

/// Script mode's fields: the script, a comment, the trust box and Compile.
fn script_fields(ui: &mut egui::Ui, id: egui::Id, d: &mut RuleDialog, worker: &Worker) {
    let request_side = d.request_side;
    ui.label(grey(
        if request_side {
            "Script (requestResponse, utilities; return the HttpRequest)"
        } else {
            "Script (requestResponse, utilities; return the HttpResponse)"
        },
        12.0,
    ));
    let before = d.draft.script.clone();
    if let Some(script) = d.draft.script.as_mut() {
        ui.add(
            egui::TextEdit::multiline(script)
                .id(id.with("script"))
                .code_editor()
                .desired_rows(8)
                .desired_width(f32::INFINITY),
        );
    }
    if d.draft.script != before {
        // Edited code is not the code the user trusted.
        d.trusted = false;
        d.compile_errors = None;
    }
    ui.horizontal(|row| {
        row.label("Comment:");
        row.add(egui::TextEdit::singleline(&mut d.draft.comment).desired_width(380.0));
    });
    ui.label(
        egui::RichText::new("Scripts can access your files and network and run on every proxied message. Only add code you trust.")
            .color(crate::theme::bad()),
    );
    ui.horizontal(|row| {
        row.checkbox(
            &mut d.trusted,
            "I trust this Java code to access my files and network",
        );
        let compile = row
            .add_enabled(!worker.is_running(), egui::Button::new("Compile"))
            .on_hover_text("Check the script with the Java compiler; it is not run");
        if compile.clicked()
            && let Some(script) = d.draft.script.clone()
        {
            worker.compile(row.ctx(), script);
        }
    });
    match d.compile_errors.as_deref() {
        Some("") => {
            ui.label(egui::RichText::new("Compiled without errors.").color(crate::theme::good()));
        }
        Some(errors) => {
            ui.label(grey("Compilation errors", 12.0));
            let mut shown = errors.to_string();
            ui.add(
                egui::TextEdit::multiline(&mut shown)
                    .interactive(false)
                    .desired_rows(4)
                    .desired_width(f32::INFINITY)
                    .font(egui::TextStyle::Monospace),
            );
        }
        None => {}
    }
}

fn rule_dialog(ctx: &egui::Context, id: egui::Id, rules: &mut Vec<MrRule>) {
    let Some(mut d) = ctx.data(|m| m.get_temp::<RuleDialog>(id)) else {
        return;
    };
    let title = if d.index.is_some() {
        "Edit match/replace rule"
    } else {
        "Add match/replace rule"
    };
    let worker = Worker::of(ctx, id);
    if let Some(done) = worker.0.lock().take() {
        d.take(done);
    }
    let mut keep = true;
    let mut close = false;
    crate::dialog::window(title)
        .id(id.with("window"))
        .resizable(true)
        .default_width(620.0)
        .show_dialog(ctx, &mut keep, |ui| {
            ui.horizontal(|row| {
                let script = d.draft.script.is_some();
                if row.selectable_label(!script, "Settings mode").clicked() && script {
                    d.draft.script = None;
                }
                if row
                    .selectable_label(script, "Script mode")
                    .on_hover_text("A Java Bambda that edits the message: it gets requestResponse and utilities and returns the edited request or response")
                    .clicked()
                    && !script
                {
                    d.draft.script = Some(script_template(d.request_side));
                    d.draft.scope = MrScope::default_for(d.request_side);
                    d.trusted = false;
                }
            });
            if d.draft.script.is_some() {
                script_fields(ui, id, &mut d, &worker);
            } else {
            egui::Grid::new(id.with("fields"))
                .num_columns(2)
                .show(ui, |g| {
                    g.label("Type:");
                    egui::ComboBox::from_id_salt(id.with("type"))
                        .width(180.0)
                        .selected_text(d.draft.scope.label())
                        .show_ui(g, |c| {
                            for scope in MrScope::for_side(d.request_side) {
                                c.selectable_value(&mut d.draft.scope, scope, scope.label());
                            }
                        });
                    g.end_row();
                    g.label("Match:");
                    g.add(
                        egui::TextEdit::singleline(&mut d.draft.match_)
                            .desired_width(380.0)
                            .font(egui::TextStyle::Monospace),
                    );
                    g.end_row();
                    g.label("Replace:");
                    g.add(
                        egui::TextEdit::singleline(&mut d.draft.replacement)
                            .desired_width(380.0)
                            .font(egui::TextStyle::Monospace),
                    );
                    g.end_row();
                    g.label("");
                    g.checkbox(&mut d.draft.is_regex, "Regex match")
                        .on_hover_text(
                            "Select to use regular expression matching. \
                     Deselect to make matches literal.",
                        );
                    g.end_row();
                    g.label("Comment:");
                    g.add(egui::TextEdit::singleline(&mut d.draft.comment).desired_width(380.0));
                    g.end_row();
                });
            }
            if let Some(problem) = d.problem() {
                ui.label(egui::RichText::new(problem).color(crate::theme::bad()));
            }
            ui.separator();
            ui.columns(2, |cols| {
                cols[0].label(grey(
                    if d.request_side {
                        "Original request"
                    } else {
                        "Original response"
                    },
                    12.0,
                ));
                cols[0].add(
                    egui::TextEdit::multiline(&mut d.sample)
                        .id(id.with("sample"))
                        .desired_rows(10)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );
                cols[1].label(grey(
                    if d.request_side {
                        "Auto-modified request"
                    } else {
                        "Auto-modified response"
                    },
                    12.0,
                ));
                let mut shown = d.tested.clone().unwrap_or_default();
                cols[1].add(
                    egui::TextEdit::multiline(&mut shown)
                        .id(id.with("tested"))
                        .interactive(false)
                        .desired_rows(10)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );
            });
            if let Some(why) = &d.tag_problem {
                ui.label(
                    egui::RichText::new(format!("The rule changed nothing: {why}"))
                        .color(crate::theme::bad()),
                );
            }
            ui.horizontal(|row| {
                if row
                    .add_enabled(!worker.is_running(), egui::Button::new("Test"))
                    .on_hover_text("Run this rule over the sample with the proxy's rule engine")
                    .clicked()
                {
                    if d.draft.script.is_some() && d.trusted {
                        let d = d.clone();
                        worker.start(row.ctx(), move || Done::Tested(d.test_result(None).0));
                    } else if let Some(session) = crate::conversion_tags_ui::session(row.ctx()) {
                        d.test_in(&session);
                    } else {
                        d.test();
                    }
                }
                if worker.is_running() {
                    row.spinner();
                }
                row.add_space(16.0);
                let ok = row
                    .add_enabled(d.problem().is_none(), egui::Button::new("OK"))
                    .on_disabled_hover_text(d.problem().unwrap_or(""));
                if ok.clicked() && d.save(rules).is_ok() {
                    close = true;
                }
                if row.button("Cancel").clicked() {
                    close = true;
                }
            });
        });
    if close || !keep {
        ctx.data_mut(|m| {
            m.remove::<RuleDialog>(id);
            m.remove::<Worker>(Worker::id(id));
        });
    } else {
        ctx.data_mut(|m| m.insert_temp(id, d));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1698: Escape closes the rule dialog and adds no rule.
    #[test]
    fn escape_closes_the_rule_dialog() {
        let ctx = egui::Context::default();
        let id = egui::Id::unique("rule_dialog_escape_test");
        let mut rules: Vec<MrRule> = Vec::new();
        ctx.data_mut(|m| m.insert_temp(id, RuleDialog::add(true)));
        let open = |ctx: &egui::Context| ctx.data(|m| m.get_temp::<RuleDialog>(id)).is_some();
        crate::dialog::testing::frame(&ctx, vec![], |ui| rule_dialog(ui.ctx(), id, &mut rules));
        assert!(open(&ctx));
        crate::dialog::testing::frames_then_escape(&ctx, |ui| {
            rule_dialog(ui.ctx(), id, &mut rules)
        });
        assert!(!open(&ctx));
        assert!(rules.is_empty());
    }

    #[test]
    fn the_test_pane_shows_the_rewritten_request() {
        let mut d = RuleDialog::add(true);
        d.draft.match_ = "^User-Agent:.*$".into();
        d.draft.replacement = "User-Agent: WebProbe".into();
        d.draft.is_regex = true;
        d.draft.enabled = false; // Test runs the draft even when it is off
        d.test();
        let out = d.tested.clone().unwrap();
        assert!(out.contains("User-Agent: WebProbe\n"), "{out}");
        assert!(!out.contains("Mozilla"), "{out}");
        assert!(out.starts_with("GET /index.html HTTP/1.1\n"), "{out}");
    }

    /// #1752: Test shows what the Proxy would send: tags expanded only when
    /// they are switched on for the rules. RFC 4648: BASE64("foobar").
    #[test]
    fn the_test_pane_expands_conversion_tags_when_the_rules_do() {
        let shared = webprobe_core::net::Shared::in_memory();
        let mut d = RuleDialog::add(true);
        d.draft.match_ = "^User-Agent:.*$".into();
        d.draft.replacement = "User-Agent: <@base64-encode>foobar</@base64-encode>".into();
        d.draft.is_regex = true;
        d.test_in(&shared);
        let out = d.tested.clone().unwrap();
        assert!(
            out.contains("User-Agent: <@base64-encode>foobar</@base64-encode>\n"),
            "{out}"
        );
        let mut settings = webprobe_core::tool_settings::get(&shared);
        settings.match_replace_expand_tags = true;
        webprobe_core::tool_settings::set(&shared, settings);
        d.test_in(&shared);
        let out = d.tested.clone().unwrap();
        assert!(out.contains("User-Agent: Zm9vYmFy\n"), "{out}");
        assert_eq!(d.tag_problem, None);
    }

    /// Test says in the dialog why a tag cannot be used, and leaves the event
    /// log alone: it says a problem once, and that is for the Proxy.
    #[test]
    fn the_test_pane_says_why_a_conversion_tag_cannot_be_used() {
        let shared = webprobe_core::net::Shared::in_memory();
        let mut settings = webprobe_core::tool_settings::get(&shared);
        settings.match_replace_expand_tags = true;
        webprobe_core::tool_settings::set(&shared, settings);
        let mut d = RuleDialog::add(true);
        d.draft.match_ = "^User-Agent:.*$".into();
        d.draft.is_regex = true;
        d.draft.replacement = "User-Agent: <@base64-encod>foobar</@base64-encod>".into();
        let before = shared.events.lock().len();
        d.test_in(&shared);
        assert!(d.tested.as_ref().unwrap().contains("Mozilla/5.0"));
        let why = d.tag_problem.clone().unwrap();
        assert!(why.contains("base64-encod"), "{why}");
        assert_eq!(shared.events.lock().len(), before);
        // The next Test that works takes the message away.
        d.draft.replacement = "User-Agent: <@base64-encode>foobar</@base64-encode>".into();
        d.test_in(&shared);
        assert_eq!(d.tag_problem, None);
    }

    /// #1859: a script that did not start says so in its row, and Retry is
    /// reported once pressed.
    #[test]
    fn a_script_that_did_not_start_offers_a_retry() {
        use webprobe_core::mr_script::ScriptError;
        let ctx = egui::Context::default();
        let error = ScriptError::Compile("';' expected".into());
        // The painted texts with their centres, and whether Retry was pressed.
        let frame = |events: Vec<egui::Event>, error: Option<ScriptError>| {
            let mut retry = false;
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(600.0, 200.0),
                )),
                events,
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| retry |= script_state(ui, error.clone()));
            let mut texts = Vec::new();
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape {
                    texts.push((
                        t.galley.text().to_string(),
                        t.visual_bounding_rect().center(),
                    ));
                }
            }
            out.drop_without_applying_deltas();
            (texts, retry)
        };
        let has = |texts: &[(String, egui::Pos2)], text: &str| texts.iter().any(|t| t.0 == text);
        let (texts, retry) = frame(vec![], None);
        assert!(has(&texts, "Edit to change") && !has(&texts, "Retry"));
        assert!(!retry);
        frame(vec![], Some(error.clone()));
        let (texts, retry) = frame(vec![], Some(error.clone()));
        assert!(has(&texts, "did not start"), "{texts:?}");
        assert!(!retry);
        let pos = texts.iter().find(|t| t.0 == "Retry").unwrap().1;
        let button = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        frame(
            vec![egui::Event::PointerMoved(pos), button(true)],
            Some(error.clone()),
        );
        assert!(frame(vec![button(false)], Some(error)).1);
    }

    /// #1191: a Script-mode rule needs a script and the trust box ticked to
    /// be saved; untrusted, Test runs nothing.
    #[test]
    fn a_script_rule_needs_the_trust_box() {
        let mut d = RuleDialog::add(true);
        d.draft.script = Some(script_template(true));
        assert!(d.problem().unwrap().contains("trust"));
        d.test();
        assert!(
            d.tested.clone().unwrap().contains("trust"),
            "{:?}",
            d.tested
        );
        let mut rules = Vec::new();
        assert!(d.save(&mut rules).is_err());
        d.draft.script = Some("   ".into());
        assert_eq!(d.problem(), Some("Write the script first."));
    }

    #[test]
    fn an_invalid_regex_cannot_be_saved() {
        let mut rules = vec![MrRule::default_for(true)];
        let mut d = RuleDialog::edit(0, &rules[0], true);
        d.draft.match_ = "(unclosed".into();
        d.draft.is_regex = true;
        assert!(d.problem().is_some());
        assert!(d.save(&mut rules).is_err());
        assert_eq!(rules[0], MrRule::default_for(true));
        d.draft.is_regex = false; // the same text is a valid literal
        d.save(&mut rules).unwrap();
        assert_eq!(rules[0].match_, "(unclosed");
        let add = RuleDialog::add(true);
        add.save(&mut rules).unwrap();
        assert_eq!(rules.len(), 2);
    }
}
