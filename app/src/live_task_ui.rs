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
        crawl: net::LiveCrawlOptions::default(),
    }
}

/// Burp's predefined live tasks: the task-type dropdown fills the dialog
/// from one of these (#1028 review).
pub const PREDEFINED: [(&str, LiveKind); 2] = [
    (
        "Live passive crawl from Proxy (all traffic)",
        LiveKind::PassiveCrawl,
    ),
    ("Live audit from Proxy (all traffic)", LiveKind::Audit),
];

/// The draft a predefined task gives: its kind, Proxy only, every URL.
pub fn predefined(kind: LiveKind) -> LiveTask {
    LiveTask { kind, ..draft() }
}

/// The wizard's steps, in order (#1028 review).
pub const STEPS: [&str; 3] = ["Task details", "Scan configuration", "Resource pool"];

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
        let title = format!("Live task {}: {}", t.id, t.title());
        crate::widgets::TaskCard::new(("live-task-card", t.id), &title)
            .width(width)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(&title)
                                .strong()
                                .size(13.0)
                                .color(theme::ink()),
                        )
                        .truncate()
                        .selectable(false),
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
                ui.add(
                    egui::Label::new(
                        RichText::new(if t.paused { "Paused" } else { subtitle(t.kind) })
                            .size(12.0)
                            .color(theme::ink_dim()),
                    )
                    .selectable(false),
                );
            });
    }
}

/// The "New live task" window: Burp's wizard, Task details, Scan
/// configuration and Resource pool; OK on any step makes the task.
pub fn dialog(app: &mut App, ctx: &egui::Context) {
    let step_id = egui::Id::unique("new_live_step");
    if !app.dash.new_live_open {
        ctx.data_mut(|d| d.remove::<usize>(step_id));
        return;
    }
    let mut step: usize = ctx.data(|d| d.get_temp(step_id)).unwrap_or(0);
    let mut open = true;
    let mut done = false;
    egui::Window::new("New live task")
        .default_pos(theme::window_pos(ctx))
        .open(&mut open)
        .collapsible(false)
        .default_width(520.0)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                for (i, name) in STEPS.iter().enumerate() {
                    let text = RichText::new(format!("{}. {name}", i + 1)).size(12.5);
                    if ui
                        .selectable_label(step == i, if step == i { text.strong() } else { text })
                        .clicked()
                    {
                        step = i;
                    }
                }
            });
            ui.separator();
            match step {
                0 => details_step(app, ui),
                1 => config_step(app, ui),
                _ => pool_step(app, ui),
            }
            ui.add_space(8.0);
            let task = task_of(
                &app.dash.new_live,
                app.dash.new_live_scope,
                &app.dash.new_live_custom,
            );
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(step > 0, egui::Button::new("Back"))
                    .clicked()
                {
                    step -= 1;
                }
                if ui
                    .add_enabled(step + 1 < STEPS.len(), egui::Button::new("Next"))
                    .clicked()
                {
                    step += 1;
                }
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
        step = 0;
    }
    ctx.data_mut(|d| d.insert_temp(step_id, step));
}

/// Step 1: the predefined-task dropdown, task type, tools scope, URL scope
/// and duplicate items.
fn details_step(app: &mut App, ui: &mut Ui) {
    let d = &mut app.dash.new_live;
    ui.label(RichText::new("Task type").strong().size(13.5));
    egui::ComboBox::from_id_salt("new_live_predefined")
        .selected_text("Predefined task ...")
        .width(320.0)
        .show_ui(ui, |ui| {
            for (name, kind) in PREDEFINED {
                if ui.selectable_label(false, name).clicked() {
                    *d = predefined(kind);
                    app.dash.new_live_scope = 0;
                }
            }
        });
    let d = &mut app.dash.new_live;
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
}

fn hint(ui: &mut Ui, text: &str) {
    ui.add(
        egui::Label::new(RichText::new(text).size(12.0).color(theme::ink_faint()))
            .wrap_mode(egui::TextWrapMode::Wrap),
    );
}

/// Step 2: the scan configuration. A live task runs its type's built-in
/// configuration (passive checks, or adding links and the item itself);
/// WebProbe has no other configuration for live tasks yet, so the step
/// shows the one that runs.
fn config_step(app: &mut App, ui: &mut Ui) {
    ui.label(RichText::new("Scan configuration").strong().size(13.5));
    let kind = app.dash.new_live.kind;
    if kind == LiveKind::PassiveCrawl {
        crawl_options(app, ui);
        return;
    }
    ui.add(egui::RadioButton::new(true, subtitle(kind)));
    hint(
        ui,
        match kind {
            LiveKind::Audit => {
                "Runs the passive audit checks on each response the task takes. It sends no requests of its own."
            }
            LiveKind::PassiveCrawl => {
                "Adds each item the task takes, and the links in its response, to the site map. It sends no requests of its own."
            }
        },
    );
}

/// A live passive crawl's settings (Burp's `crawler.live_passive_crawl`):
/// set here, or taken from a library configuration that has them.
fn crawl_options(app: &mut App, ui: &mut Ui) {
    let configs = app.dash.scan_lib.live_crawl_configs();
    // A library configuration's scope_type / custom_scope sets the task's
    // URL scope (Task details) as well.
    let mut picked_scope = None;
    let o = &mut app.dash.new_live.crawl;
    egui::ComboBox::from_id_salt("new_live_crawl_config")
        .selected_text("Use a library configuration ...")
        .width(320.0)
        .show_ui(ui, |ui| {
            if ui.selectable_label(false, "Burp's defaults").clicked() {
                *o = net::LiveCrawlOptions::default();
            }
            for (name, tree) in &configs {
                if ui.selectable_label(false, name).clicked() {
                    *o = net::LiveCrawlOptions::default().from_tree(tree);
                    picked_scope = net::live_crawl_scope(tree);
                }
            }
        });
    ui.add_space(4.0);
    ui.checkbox(
        &mut o.add_item_itself,
        "Add the requested item itself to the site map",
    );
    ui.checkbox(&mut o.add_links, "Add links found in its response");
    ui.add_enabled_ui(o.add_links, |ui| {
        ui.indent("live_crawl_links", |ui| {
            ui.checkbox(&mut o.add_urls_in_scope, "URLs in suite scope");
            ui.checkbox(&mut o.add_same_domain, "URLs on the same domain");
            ui.checkbox(&mut o.add_all_urls, "All URLs");
        });
    });
    ui.checkbox(
        &mut o.add_form_submissions,
        "Add the submissions of GET forms in its response",
    );
    hint(
        ui,
        "Proxy items are in the history, which the site map shows, whatever is chosen here. The task sends no requests of its own.",
    );
    if let Some(scope) = picked_scope {
        (app.dash.new_live_scope, app.dash.new_live_custom) = scope_fields(&scope);
    }
}

/// The dialog's URL scope fields for `scope`: the inverse of [`task_of`]'s
/// reading of them.
fn scope_fields(scope: &LiveUrlScope) -> (usize, String) {
    match scope {
        LiveUrlScope::Everything => (0, String::new()),
        LiveUrlScope::Suite => (1, String::new()),
        LiveUrlScope::Custom(prefixes) => (2, prefixes.join("\n")),
    }
}

/// Step 3: the resource pool. Live passive tasks send no requests, so they
/// use the default pool and take nothing from it.
fn pool_step(app: &mut App, ui: &mut Ui) {
    ui.label(RichText::new("Resource pool").strong().size(13.5));
    let _ = app;
    ui.add(egui::RadioButton::new(true, "Default resource pool"));
    hint(
        ui,
        "Live passive tasks send no requests of their own, so the pool's request limits do not slow them down.",
    );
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
        for scope in [
            LiveUrlScope::Everything,
            LiveUrlScope::Suite,
            LiveUrlScope::Custom(vec!["https://a.test/api".into(), "https://b.test/".into()]),
        ] {
            let (i, text) = scope_fields(&scope);
            assert_eq!(task_of(&d, i, &text).unwrap().url_scope, scope);
        }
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

    /// #1028 review: the predefined tasks are Burp's two built-in live
    /// tasks, Proxy only and every URL; the wizard has Burp's three steps.
    #[test]
    fn predefined_tasks_fill_the_dialog() {
        for (name, kind) in PREDEFINED {
            let t = task_of(&predefined(kind), 0, "").unwrap();
            assert_eq!(t.kind, kind);
            assert!(t.proxy && !t.repeater && !t.intruder, "{name}");
            assert_eq!(t.url_scope, LiveUrlScope::Everything);
            assert!(name.ends_with("from Proxy (all traffic)"));
        }
        assert_eq!(
            STEPS,
            ["Task details", "Scan configuration", "Resource pool"]
        );
    }
}
