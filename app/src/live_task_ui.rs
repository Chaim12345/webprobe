//! #1028: Dashboard > "New live task": Burp's live-task dialog (task type,
//! tools scope, URL scope, duplicate items) and the cards of the tasks it
//! made. The tasks run in the engine (`net::live_tasks`).

use eframe::egui::{self, RichText, Ui};
use webprobe_core::net::{self, LiveKind, LiveTask, LiveUrlScope};

use crate::App;
use crate::theme::{self, c};

/// The dialog's starting point: a live audit of Proxy traffic, every URL.
pub fn draft() -> LiveTask {
    LiveTask {
        id: 0,
        kind: LiveKind::Audit,
        proxy: true,
        repeater: false,
        intruder: false,
        url_scope: LiveUrlScope::Everything,
        skip_duplicates: false,
        paused: false,
        taken: Vec::new(),
    }
}

/// The task the dialog's fields describe; None while no tool is chosen.
pub fn task_of(draft: &LiveTask, scope: usize, custom: &str) -> Option<LiveTask> {
    if !(draft.proxy || draft.repeater || draft.intruder) {
        return None;
    }
    let url_scope = match scope {
        0 => LiveUrlScope::Everything,
        1 => LiveUrlScope::Suite,
        _ => LiveUrlScope::Custom(
            custom
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect(),
        ),
    };
    Some(LiveTask {
        url_scope,
        ..draft.clone()
    })
}

/// The card subtitle, as Burp's built-in live tasks word it.
fn subtitle(kind: LiveKind) -> &'static str {
    match kind {
        LiveKind::Audit => "Audit checks - passive",
        LiveKind::PassiveCrawl => "Add links. Add item itself.",
    }
}

/// The added tasks' cards, under the built-in ones in the Tasks rail.
pub fn cards(app: &mut App, ui: &mut Ui, width: f32) {
    let tasks = net::live_tasks(&app.shared);
    for t in tasks.list() {
        egui::Frame::NONE
            .fill(theme::surface())
            .stroke(egui::Stroke::new(1.0, theme::line()))
            .corner_radius(4.0)
            .inner_margin(egui::Margin::symmetric(14, 10))
            .outer_margin(egui::Margin::symmetric(8, 4))
            .show(ui, |ui| {
                ui.set_width(width);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("Live task {}: {}", t.id, t.title()))
                                .strong()
                                .size(13.0)
                                .color(theme::ink()),
                        )
                        .truncate(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(RichText::new(theme::icon::TRASH).size(14.0))
                                    .frame(false),
                            )
                            .on_hover_text("Delete task")
                            .clicked()
                        {
                            tasks.remove(t.id);
                        }
                        let glyph = if t.paused {
                            theme::icon::PLAY_CIRCLE
                        } else {
                            theme::icon::PAUSE_CIRCLE
                        };
                        if ui
                            .add(egui::Button::new(RichText::new(glyph).size(14.0)).frame(false))
                            .on_hover_text(if t.paused { "Resume" } else { "Pause" })
                            .clicked()
                        {
                            tasks.set_paused(t.id, !t.paused);
                        }
                    });
                });
                ui.label(
                    RichText::new(if t.paused { "Paused" } else { subtitle(t.kind) })
                        .size(12.0)
                        .color(theme::ink_dim()),
                );
            });
    }
}

/// The "New live task" window.
pub fn dialog(app: &mut App, ctx: &egui::Context) {
    if !app.dash.new_live_open {
        return;
    }
    let mut open = true;
    let mut done = false;
    egui::Window::new("New live task")
        .default_pos(theme::window_pos(ctx))
        .open(&mut open)
        .collapsible(false)
        .default_width(520.0)
        .show(ctx, |ui| {
            let d = &mut app.dash.new_live;
            ui.label(RichText::new("Task type").strong().size(13.5));
            ui.radio_value(&mut d.kind, LiveKind::Audit, "Live audit");
            ui.radio_value(&mut d.kind, LiveKind::PassiveCrawl, "Live passive crawl");
            ui.add_space(6.0);
            ui.label(RichText::new("Tools scope").strong().size(13.5));
            ui.horizontal(|ui| {
                ui.checkbox(&mut d.proxy, "Proxy");
                ui.checkbox(&mut d.repeater, "Repeater");
                ui.checkbox(&mut d.intruder, "Intruder");
            });
            ui.add_space(6.0);
            ui.label(RichText::new("URL scope").strong().size(13.5));
            ui.radio_value(&mut app.dash.new_live_scope, 0, "Everything");
            ui.radio_value(
                &mut app.dash.new_live_scope,
                1,
                "Suite scope (defined in Target > Scope)",
            );
            ui.radio_value(
                &mut app.dash.new_live_scope,
                2,
                "Custom scope (one URL prefix per line)",
            );
            if app.dash.new_live_scope == 2 {
                ui.add(
                    egui::TextEdit::multiline(&mut app.dash.new_live_custom)
                        .desired_rows(3)
                        .desired_width(480.0)
                        .hint_text("https://example.com/app/"),
                );
            }
            ui.add_space(6.0);
            ui.checkbox(
                &mut app.dash.new_live.skip_duplicates,
                "Ignore duplicate items based on URL and parameter names",
            );
            ui.add_space(8.0);
            let task = task_of(
                &app.dash.new_live,
                app.dash.new_live_scope,
                &app.dash.new_live_custom,
            );
            ui.horizontal(|ui| {
                let ok =
                    egui::Button::new(RichText::new("OK").strong().color(egui::Color32::WHITE))
                        .fill(c(theme::ORANGE_1))
                        .min_size(egui::vec2(70.0, 24.0));
                if ui
                    .add_enabled(task.is_some(), ok)
                    .on_disabled_hover_text("Choose at least one tool")
                    .clicked()
                    && let Some(task) = task
                {
                    let title = task.title();
                    net::live_tasks(&app.shared).add(task);
                    crate::feedback::toast(
                        crate::feedback::Level::Success,
                        format!("Added: {title}"),
                    );
                    done = true;
                }
                if ui.button("Cancel").clicked() {
                    done = true;
                }
            });
        });
    if !open || done {
        app.dash.new_live_open = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1028: the dialog's fields make the task; no tool, no task.
    #[test]
    fn the_dialog_fields_make_the_task() {
        let mut d = draft();
        d.repeater = true;
        d.skip_duplicates = true;
        let t = task_of(&d, 2, " https://a.test/api \n\n").unwrap();
        assert_eq!(
            t.url_scope,
            LiveUrlScope::Custom(vec!["https://a.test/api".into()])
        );
        assert!(t.proxy && t.repeater && t.skip_duplicates);
        assert_eq!(task_of(&d, 1, "").unwrap().url_scope, LiveUrlScope::Suite);
        d.proxy = false;
        d.repeater = false;
        assert!(task_of(&d, 0, "").is_none());
    }
}
