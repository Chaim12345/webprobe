//! Match-and-replace rules table.
//!
//! Widget labels and tooltips follow the Burp Suite rule editor:
//! "Direction", "Match:", "Replace:", "Comment:", and "Regex match"
//! tooltip. Each list offers the scopes of its own side (`MrScope::for_side`).

use eframe::egui;

use crate::rules::{MrRule, MrScope, RuleEdit, apply_rules, edit_rules};
use crate::theme;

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
    egui::ScrollArea::horizontal().id_salt(("mr_scroll", request_side)).show(ui, |scroll_ui| {
        egui::Grid::new(("mr_rules", request_side))
            .striped(true)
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
                    // Include `request_side`: both sections render index 0, and
                    // identical salts collide ("Second use of widget ID").
                    grid_ui.push_id(("mr_rule", request_side, index), |row_ui| {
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

                        row_ui.add(
                            egui::TextEdit::singleline(&mut rule.match_)
                                .desired_width(200.0)
                                .hint_text("Regex / text to match")
                                .font(egui::TextStyle::Monospace),
                        );

                        row_ui.label(
                            egui::RichText::new("→").color(theme::c(theme::ORANGE)),
                        );

                        row_ui.add(
                            egui::TextEdit::singleline(&mut rule.replacement)
                                .desired_width(160.0)
                                .hint_text("Replacement (empty match on a header scope adds it as a header)")
                                .font(egui::TextStyle::Monospace),
                        );

                        row_ui.add(
                            egui::TextEdit::singleline(&mut rule.comment)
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
                                            .color(theme::c(theme::BAD)),
                                    );
                            }
                        });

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
                    });
                    grid_ui.end_row();
                }

                if let Some(e) = edit {
                    edit_rules(rules, e, request_side);
                }
            });
    });

    ui.add_space(4.0);
    let add_label = if request_side {
        "+ request rule"
    } else {
        "+ response rule"
    };
    if ui
        .button(add_label)
        .on_hover_text("Add an enabled rule with an empty match, replacement, and comment.")
        .clicked()
    {
        edit_rules(rules, RuleEdit::Add, request_side);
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
        }
    }

    /// Why the draft cannot be saved, if it cannot.
    pub fn problem(&self) -> Option<&'static str> {
        if !self.draft.pattern_is_valid() {
            Some("The match expression is not a valid regular expression.")
        } else {
            None
        }
    }

    /// Run the draft (enabled, on its own) over the sample. The sample is
    /// edited with plain line breaks; the engine sees CRLF, as on the wire.
    pub fn test(&mut self) {
        let mut rule = self.draft.clone();
        rule.enabled = true;
        let wire = self.sample.replace("\r\n", "\n").replace('\n', "\r\n");
        let out = apply_rules(wire.as_bytes(), std::slice::from_ref(&rule));
        self.tested = Some(String::from_utf8_lossy(&out).replace("\r\n", "\n"));
    }

    /// Store the draft in `rules`. Refuses an invalid regex.
    pub fn save(&self, rules: &mut Vec<MrRule>) -> Result<(), &'static str> {
        if let Some(problem) = self.problem() {
            return Err(problem);
        }
        match self.index {
            Some(i) if i < rules.len() => rules[i] = self.draft.clone(),
            Some(_) => return Err("The rule being edited no longer exists."),
            None => rules.push(self.draft.clone()),
        }
        Ok(())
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
    let mut keep = true;
    let mut close = false;
    egui::Window::new(title)
        .id(id.with("window"))
        .open(&mut keep)
        .collapsible(false)
        .resizable(true)
        .default_width(620.0)
        .show(ctx, |ui| {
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
            if let Some(problem) = d.problem() {
                ui.label(egui::RichText::new(problem).color(theme::c(theme::BAD)));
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
            ui.horizontal(|row| {
                if row
                    .button("Test")
                    .on_hover_text("Run this rule over the sample with the proxy's rule engine")
                    .clicked()
                {
                    d.test();
                }
                row.add_space(16.0);
                let ok = row
                    .add_enabled(d.problem().is_none(), egui::Button::new("OK"))
                    .on_disabled_hover_text("Fix the regular expression first");
                if ok.clicked() && d.save(rules).is_ok() {
                    close = true;
                }
                if row.button("Cancel").clicked() {
                    close = true;
                }
            });
        });
    if close || !keep {
        ctx.data_mut(|m| m.remove::<RuleDialog>(id));
    } else {
        ctx.data_mut(|m| m.insert_temp(id, d));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
