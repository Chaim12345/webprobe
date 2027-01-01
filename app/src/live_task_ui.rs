//! #1028: Dashboard > "New live task": Burp's live-task wizard (scan details,
//! scan configuration, resource pool) and the cards of the tasks it made.
//! The tasks collect in the engine (`net::live_tasks`); an active audit's
//! items are turned into scan tasks by `live_active` (UG-2).

use crate::dialog::WindowExt as _;
use eframe::egui::{self, RichText, Ui};
use webprobe_core::burp_config;
use webprobe_core::live_active;
use webprobe_core::net::{self, LiveKind, LiveTask, LiveUrlScope};
use webprobe_core::resource_pool::PoolOptions;

use crate::App;
use crate::theme;

/// The dialog's starting point: a passive audit of Proxy traffic, every URL.
/// Never an active one: that sends attack traffic and is the user's choice.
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
        active: false,
        configs: Vec::new(),
        settings: None,
        pool: None,
    }
}

/// One of Burp's predefined live tasks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Predefined {
    PassiveScan,
    ActiveScan,
    AddItems,
    AddLinks,
}

/// The predefined-task dropdown, in Burp's words and order.
pub const PREDEFINED: [(&str, Predefined); 4] = [
    (
        "Passively scan all traffic through Proxy",
        Predefined::PassiveScan,
    ),
    (
        "Actively scan all in-scope traffic through Proxy",
        Predefined::ActiveScan,
    ),
    (
        "Add all items requested through Proxy to site map",
        Predefined::AddItems,
    ),
    (
        "Add all links observed in traffic through Proxy to site map",
        Predefined::AddLinks,
    ),
];

/// The draft a predefined task gives, and its URL scope choice.
pub fn predefined(which: Predefined) -> (LiveTask, usize) {
    let mut task = draft();
    let mut scope = 0;
    match which {
        Predefined::PassiveScan => {}
        Predefined::ActiveScan => {
            task.active = true;
            scope = 1;
        }
        Predefined::AddItems => {
            task.kind = LiveKind::PassiveCrawl;
            task.crawl.add_item_itself = true;
            task.crawl.add_links = false;
        }
        Predefined::AddLinks => {
            task.kind = LiveKind::PassiveCrawl;
            task.crawl.add_item_itself = false;
            task.crawl.add_links = true;
            task.crawl.add_all_urls = true;
        }
    }
    (task, scope)
}

/// The wizard's steps, in order (#1028 review).
pub const STEPS: [&str; 3] = ["Scan details", "Scan configuration", "Resource pool"];

/// The columns of the resource pool step's table.
pub const POOL_COLUMNS: [&str; 7] = [
    "Selected",
    "Resource pool",
    "Concurrent requests",
    "Request delay",
    "Random delay",
    "Delay increment",
    "Auto throttle",
];

/// The task the dialog's fields describe; None while no tool is chosen.
pub fn task_of(draft: &LiveTask, scope: usize, custom: &net::ScopeRules) -> Option<LiveTask> {
    if !(draft.proxy || draft.repeater || draft.intruder) {
        return None;
    }
    let url_scope = match scope {
        0 => LiveUrlScope::Everything,
        1 => LiveUrlScope::Suite,
        _ => LiveUrlScope::Own(custom.clone()),
    };
    let mut task = LiveTask {
        url_scope,
        ..draft.clone()
    };
    // What only an active audit has does not travel with another task.
    task.active &= task.kind == LiveKind::Audit;
    if !task.active {
        task.configs.clear();
        task.settings = None;
        task.pool = None;
    }
    Some(task)
}

/// An active audit's scanner settings, taken now: the chosen library
/// configurations applied over the current settings, as New scan does.
fn with_settings(app: &mut App, mut task: LiveTask) -> LiveTask {
    if task.active {
        let mut picked = std::mem::take(&mut task.configs);
        std::mem::swap(&mut app.dash.scan_lib.launch, &mut picked);
        let (settings, applied) = crate::scan_library_ui::launch_settings(app);
        std::mem::swap(&mut app.dash.scan_lib.launch, &mut picked);
        let pool = crate::pool_ui::new_live_pool(app);
        live_active::configure(&mut task, &settings, pool.as_ref());
        task.configs = applied;
    }
    task
}

/// The card subtitle, as Burp's built-in live tasks word it.
fn subtitle(kind: LiveKind, active: bool) -> &'static str {
    match kind {
        LiveKind::Audit if active => "Audit checks - active",
        LiveKind::Audit => "Audit checks - passive",
        LiveKind::PassiveCrawl => "Add links. Add item itself.",
    }
}

/// The added tasks' cards, under the built-in ones in the Tasks rail.
pub fn cards(app: &mut App, ui: &mut Ui, width: f32) {
    for t in net::live_tasks(&app.shared).cards() {
        let title = format!("Live task {}: {}", t.id, t.title);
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
                            live_active::remove(&app.shared, t.id);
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
                            live_active::set_paused(&app.shared, t.id, !t.paused);
                        }
                    });
                });
                let line = |ui: &mut Ui, text: String| {
                    ui.add(
                        egui::Label::new(RichText::new(text).size(12.0).color(theme::ink_dim()))
                            .selectable(false),
                    );
                };
                line(
                    ui,
                    if t.paused {
                        "Paused".to_string()
                    } else {
                        subtitle(t.kind, t.active).to_string()
                    },
                );
                if t.active {
                    let mut counts = webprobe_core::util::plurals(format!(
                        "{} item(s) audited, {} waiting",
                        t.audited, t.queued
                    ));
                    if t.refused > 0 {
                        counts.push_str(&format!(", {} not taken (queue full)", t.refused));
                    }
                    line(ui, counts);
                }
            });
    }
}

/// The "New live task" window: Burp's wizard, Scan details, Scan
/// configuration and Resource pool; Save on any step makes the task.
pub fn dialog(app: &mut App, ctx: &egui::Context) {
    let step_id = egui::Id::unique("new_live_step");
    if !app.dash.new_live_open {
        ctx.data_mut(|d| {
            d.remove::<usize>(step_id);
        });
        return;
    }
    let mut step: usize = ctx.data(|d| d.get_temp(step_id)).unwrap_or(0);
    let mut open = true;
    let mut done = false;
    crate::dialog::window("New live task")
        .default_pos(theme::window_pos(ctx))
        .default_width(640.0)
        .show_dialog(ctx, &mut open, |ui| {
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
            if task
                .as_ref()
                .is_some_and(|t| t.active && t.url_scope == LiveUrlScope::Everything)
            {
                ui.add(
                    egui::Label::new(
                        RichText::new("Warning: this task sends attack requests to every host seen in the chosen tools, including hosts outside your scope.")
                            .size(12.5)
                            .color(theme::warn()),
                    )
                    .wrap_mode(egui::TextWrapMode::Wrap),
                );
            }
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    done = true;
                }
                if ui
                    .add_enabled(step > 0, egui::Button::new("Previous"))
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
                let save =
                    egui::Button::new(RichText::new("Save").strong().color(egui::Color32::WHITE))
                        .fill(theme::accent_strong())
                        .min_size(egui::vec2(70.0, 24.0));
                if ui
                    .add_enabled(task.is_some(), save)
                    .on_disabled_hover_text("Choose at least one tool")
                    .clicked()
                    && let Some(task) = task
                {
                    let task = with_settings(app, task);
                    let title = task.title();
                    live_active::add(&app.shared, task);
                    crate::feedback::toast(
                        crate::feedback::Level::Success,
                        format!("Added: {title}"),
                    );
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
/// and deduplication.
fn details_step(app: &mut App, ui: &mut Ui) {
    ui.label(RichText::new("Task type").strong().size(13.5));
    egui::ComboBox::from_id_salt("new_live_predefined")
        .selected_text("Choose predefined task...")
        .width(380.0)
        .show_ui(ui, |ui| {
            for (name, which) in PREDEFINED {
                if ui.selectable_label(false, name).clicked() {
                    (app.dash.new_live, app.dash.new_live_scope) = predefined(which);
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
    ui.radio_value(&mut app.dash.new_live_scope, 1, "Suite scope");
    ui.radio_value(&mut app.dash.new_live_scope, 2, "Custom scope");
    if app.dash.new_live_scope == 1 {
        hint(
            ui,
            if app.shared.scope.lock().has_includes() {
                "As defined in Target > Scope."
            } else {
                "Target > Scope has no include rule, so the task takes nothing."
            },
        );
    }
    if app.dash.new_live_scope == 2 {
        let scope = &mut app.dash.new_live_custom;
        ui.push_id("new_live_scope", |ui| {
            crate::sessions_ui::own_scope(ui, scope)
        });
        if !scope.has_includes() {
            hint(ui, "Without an include rule the task takes nothing.");
        }
    }
    ui.add_space(6.0);
    ui.label(RichText::new("Deduplication").strong().size(13.5));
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

/// Step 2: the scan configuration. A passive audit runs the passive checks;
/// an active one runs under library configurations, picked as in New scan;
/// a crawl has its own settings.
fn config_step(app: &mut App, ui: &mut Ui) {
    if app.dash.new_live.kind == LiveKind::PassiveCrawl {
        ui.label(RichText::new("Scan configuration").strong().size(13.5));
        crawl_options(app, ui);
        return;
    }
    let active = &mut app.dash.new_live.active;
    ui.radio_value(active, false, subtitle(LiveKind::Audit, false));
    ui.radio_value(
        active,
        true,
        "Audit checks - active (sends attack requests)",
    );
    if !*active {
        hint(
            ui,
            "Runs the passive audit checks on each response the task takes. It sends no requests of its own.",
        );
        return;
    }
    ui.add_space(6.0);
    // New scan's picker, on this task's own selection.
    std::mem::swap(
        &mut app.dash.scan_lib.launch,
        &mut app.dash.new_live.configs,
    );
    crate::scan_library_ui::picker(
        app,
        ui,
        "Configurations are applied in order onto the current scan settings; where two set the same setting, the later one wins. The result belongs to this task; Settings > Scanner stays as it is.",
    );
    std::mem::swap(
        &mut app.dash.scan_lib.launch,
        &mut app.dash.new_live.configs,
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
                    let mut notes = Vec::new();
                    picked_scope = burp_config::live_crawl_scope(tree, &mut notes);
                    if !notes.is_empty() {
                        let text = format!("The URL scope of {name}: {}", notes.join("; "));
                        crate::feedback::toast(crate::feedback::Level::Warn, text);
                    }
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
        "Add the submissions of forms in its response",
    )
    .on_hover_text("With the values the page gives the fields");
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
fn scope_fields(scope: &LiveUrlScope) -> (usize, net::ScopeRules) {
    match scope {
        LiveUrlScope::Everything => (0, Default::default()),
        LiveUrlScope::Suite => (1, Default::default()),
        LiveUrlScope::Custom(prefixes) => {
            let rules = prefixes.iter().map(|p| net::ScopeRule::for_prefix(p, true));
            (2, net::ScopeRules::new(rules.collect()))
        }
        LiveUrlScope::Own(scope) => (2, scope.clone()),
    }
}

/// One pool as the table shows it, after the "Selected" column.
fn pool_cells(name: &str, limit: usize, o: &PoolOptions) -> [String; 6] {
    let concurrent = if o.concurrent_request_limit_enabled {
        limit.to_string()
    } else {
        "No limit".to_string()
    };
    let delay = if o.throttle_interval_enabled {
        format!("{} ms", o.throttle_interval_millis)
    } else {
        String::new()
    };
    let random = if o.throttle_interval_enabled
        && o.throttle_random_enabled
        && !o.throttle_increment_enabled
    {
        "Yes"
    } else {
        ""
    };
    let mut codes: Vec<u16> = Vec::new();
    if o.auto_backoff {
        if o.auto_backoff_after_429_status_returned {
            codes.push(429);
        }
        if o.auto_backoff_after_503_status_returned {
            codes.push(503);
        }
        if o.custom_auto_backoff_status_codes_enabled {
            codes.extend(&o.custom_auto_backoff_status_codes);
        }
    }
    let codes: Vec<String> = codes.iter().map(u16::to_string).collect();
    [
        name.to_string(),
        concurrent,
        delay,
        random.to_string(),
        if o.throttle_interval_enabled && o.throttle_increment_enabled {
            format!("{} ms", o.throttle_increment_millis)
        } else {
            String::new()
        },
        codes.join(", "),
    ]
}

/// Step 3: the resource pool. Only an active audit sends requests, so only
/// it can have a pool of its own.
fn pool_step(app: &mut App, ui: &mut Ui) {
    ui.label(RichText::new("Resource pool").strong().size(13.5));
    let active = app.dash.new_live.kind == LiveKind::Audit && app.dash.new_live.active;
    let limit = app.shared.scan_cfg.concurrency();
    let default = webprobe_core::resource_pool::pool_state(&app.shared).options();
    let named = webprobe_core::resource_pool::named_pools(&app.shared);
    let creating = active && app.dash.new_live_pool.is_some();
    let chosen = app.dash.new_live_existing.as_deref().filter(|_| active);
    egui::Grid::new("new_live_pools")
        .striped(true)
        .show(ui, |ui| {
            for name in POOL_COLUMNS {
                ui.label(RichText::new(name).strong().size(12.0));
            }
            ui.end_row();
            let mut line = |name: &str, picked: bool, limit: usize, options: &PoolOptions| {
                ui.label(if picked { theme::icon::CHECK } else { "" });
                for cell in pool_cells(name, limit, options) {
                    ui.label(RichText::new(cell).size(12.0));
                }
                ui.end_row();
            };
            let default_picked = !creating && chosen.is_none();
            line("Default resource pool", default_picked, limit, &default);
            for p in &named {
                let picked = !creating && chosen == Some(p.name.as_str());
                line(&p.name, picked, p.limit, &p.options);
            }
        });
    if !active {
        hint(
            ui,
            "Live passive tasks send no requests of their own, so the pool's request limits do not slow them down.",
        );
        return;
    }
    let mut new = app.dash.new_live_pool.is_some();
    ui.radio_value(&mut new, false, "Use existing resource pool");
    ui.radio_value(&mut new, true, "Create new resource pool");
    if !new {
        app.dash.new_live_pool = None;
        crate::pool_ui::pool_choice(
            ui,
            "new_live_existing_pool",
            &named,
            &mut app.dash.new_live_existing,
        );
        return;
    }
    let pool = app
        .dash
        .new_live_pool
        .get_or_insert_with(|| crate::pool_ui::blank_pool("Live audit pool"));
    crate::pool_ui::pool_fields(ui, pool);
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
            LiveUrlScope::Own(net::ScopeRules::new(vec![
                net::ScopeRule::for_prefix("https://a.test/", true),
                net::ScopeRule::for_prefix("https://a.test/logout", false),
            ])),
        ] {
            let (i, text) = scope_fields(&scope);
            assert_eq!(task_of(&d, i, &text).unwrap().url_scope, scope);
        }
        let none = net::ScopeRules::default();
        let t = task_of(&d, 2, &none).unwrap();
        assert!(t.proxy && t.repeater && t.skip_duplicates);
        assert_eq!(
            task_of(&d, 1, &Default::default()).unwrap().url_scope,
            LiveUrlScope::Suite
        );
        d.proxy = false;
        d.repeater = false;
        assert!(task_of(&d, 0, &Default::default()).is_none());
    }

    /// #2473: the dialog has the scope rule editor, and says what a scope
    /// without an include rule does.
    #[test]
    fn a_custom_scope_is_edited_as_rules() {
        use crate::ui::tests::{has_text, painted_frame};
        let mut app = App::new(net::Shared::in_memory());
        app.dash.new_live = draft();
        app.dash.new_live_open = true;
        app.dash.new_live_scope = 2;
        let ctx = egui::Context::default();
        let draw: fn(&mut App, &mut Ui) = |app, ui| dialog(app, ui.ctx());
        let hint = "Without an include rule the task takes nothing.";
        let paint = |app: &mut App| {
            painted_frame(&ctx, Vec::new(), app, draw);
            painted_frame(&ctx, Vec::new(), app, draw)
        };
        let texts = paint(&mut app);
        assert!(has_text(&texts, hint), "{texts:?}");
        assert!(has_text(&texts, "Use advanced scope control"), "{texts:?}");
        app.dash.new_live_custom = net::ScopeRules::new(vec![
            net::ScopeRule::for_prefix("https://h.test/", true),
            net::ScopeRule::for_prefix("https://h.test/logout", false),
        ]);
        let texts = paint(&mut app);
        assert!(!has_text(&texts, hint), "{texts:?}");
        for want in ["Include", "Exclude", "https://h.test/logout"] {
            assert!(has_text(&texts, want), "{want}: {texts:?}");
        }
    }

    /// UG-2: no task is active unless chosen, and only an audit can be.
    #[test]
    fn only_an_audit_the_user_chose_is_active() {
        assert!(!draft().active);
        let mut d = draft();
        d.active = true;
        assert!(task_of(&d, 1, &Default::default()).unwrap().active);
        assert_eq!(
            task_of(&d, 1, &Default::default()).unwrap().title(),
            "Live audit (active) from Proxy (suite scope)"
        );
        d.kind = LiveKind::PassiveCrawl;
        assert!(!task_of(&d, 1, &Default::default()).unwrap().active);
    }

    /// UG-2: the dropdown, the steps and the pool table hold Burp's
    /// entries; only the active predefined task sends attack traffic.
    #[test]
    fn the_wizard_holds_burps_entries() {
        assert_eq!(
            PREDEFINED.map(|p| p.0),
            [
                "Passively scan all traffic through Proxy",
                "Actively scan all in-scope traffic through Proxy",
                "Add all items requested through Proxy to site map",
                "Add all links observed in traffic through Proxy to site map",
            ]
        );
        for (name, which) in PREDEFINED {
            let (d, scope) = predefined(which);
            let t = task_of(&d, scope, &Default::default()).unwrap();
            assert!(t.proxy && !t.repeater && !t.intruder, "{name}");
            assert_eq!(t.active, which == Predefined::ActiveScan, "{name}");
            let want = if t.active {
                LiveUrlScope::Suite
            } else {
                LiveUrlScope::Everything
            };
            assert_eq!(t.url_scope, want, "{name}");
        }
        let (items, _) = predefined(Predefined::AddItems);
        assert!(items.crawl.add_item_itself && !items.crawl.add_links);
        let (links, _) = predefined(Predefined::AddLinks);
        assert!(!links.crawl.add_item_itself && links.crawl.add_links);
        assert_eq!(
            POOL_COLUMNS.join(" | "),
            "Selected | Resource pool | Concurrent requests | Request delay | Random delay | Delay increment | Auto throttle"
        );
        assert_eq!(
            pool_cells("Default resource pool", 10, &PoolOptions::default()),
            ["Default resource pool", "10", "", "", "", "429"]
        );
        assert_eq!(
            STEPS,
            ["Scan details", "Scan configuration", "Resource pool"]
        );
    }
}
