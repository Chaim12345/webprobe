//! Resource pools as the desktop shows and edits them: Settings > Project >
//! Tasks (the pool table, New..., Delete and each task's pool) and the pool
//! choice of the New scan and New live task wizards.

use eframe::egui::{self, RichText, Ui};
use webprobe_core::net;
use webprobe_core::resource_pool::{self, DEFAULT_POOL_NAME, NewPool, PoolOptions};
use webprobe_core::tasks::{TaskKind, TaskState};

use crate::App;
use crate::theme;

/// The pool table's columns, Burp's order.
const TABLE_COLUMNS: [&str; 7] = [
    "Resource pool",
    "Running tasks",
    "Concurrent requests",
    "Request delay",
    "Random delay",
    "Delay increment",
    "Auto throttle",
];

/// One pool as a row of values, in [`TABLE_COLUMNS`] order.
fn row(name: &str, p: &PoolOptions, running: usize, limit: usize) -> [String; 7] {
    let yes_no = |on: bool| if on { "Yes" } else { "No" }.to_string();
    let delayed = p.throttle_interval_enabled;
    [
        name.to_string(),
        running.to_string(),
        if p.concurrent_request_limit_enabled {
            limit.to_string()
        } else {
            "Unlimited".to_string()
        },
        if delayed {
            format!("{} ms", p.throttle_interval_millis)
        } else {
            "None".to_string()
        },
        yes_no(delayed && p.throttle_random_enabled && !p.throttle_increment_enabled),
        if delayed && p.throttle_increment_enabled {
            format!("{} ms", p.throttle_increment_millis)
        } else {
            "None".to_string()
        },
        yes_no(p.auto_backoff),
    ]
}

/// How the delay between requests varies: not at all, at random, or growing.
pub(crate) fn delay_kind(ui: &mut Ui, o: &mut PoolOptions) {
    let mut kind = if o.throttle_increment_enabled {
        2
    } else {
        u8::from(o.throttle_random_enabled)
    };
    let before = kind;
    ui.horizontal_wrapped(|ui| {
        ui.radio_value(&mut kind, 0, "Fixed");
        ui.radio_value(&mut kind, 1, "With random variations");
        ui.radio_value(&mut kind, 2, "Increase delay in increments of");
        ui.add_enabled(
            kind == 2,
            egui::DragValue::new(&mut o.throttle_increment_millis)
                .range(1..=resource_pool::MAX_DELAY_MILLIS),
        );
        ui.label("milliseconds");
    });
    if kind != before {
        o.throttle_random_enabled = kind == 1;
        o.throttle_increment_enabled = kind == 2;
    }
}

fn codes_of(text: &str) -> Vec<u16> {
    text.split([',', ' '])
        .filter_map(|c| c.trim().parse::<u16>().ok())
        .filter(|c| (100..=999).contains(c))
        .collect()
}

/// The status codes that slow a pool down, besides 429 and 503.
pub(crate) fn codes_field(ui: &mut Ui, on: bool, codes: &mut Vec<u16>) {
    let id = ui.make_persistent_id("pool_codes");
    let show = |codes: &Vec<u16>| {
        let codes: Vec<String> = codes.iter().map(u16::to_string).collect();
        codes.join(",")
    };
    crate::widgets::typed(
        ui,
        id,
        codes,
        show,
        |t| Some(codes_of(t)),
        |ui, text| {
            let edit = egui::TextEdit::singleline(text).desired_width(160.0);
            ui.add_enabled(on, edit.hint_text("CSV format (e.g. 504,505)"))
        },
    )
    .on_hover_text("Comma-separated status codes, 100 to 999.");
}

/// A pool's request limit, delay and automatic throttling.
fn limit_fields(ui: &mut Ui, pool: &mut NewPool) {
    let o = &mut pool.options;
    ui.horizontal(|ui| {
        ui.checkbox(
            &mut o.concurrent_request_limit_enabled,
            "Maximum concurrent requests:",
        );
        ui.add_enabled(
            o.concurrent_request_limit_enabled,
            egui::DragValue::new(&mut pool.limit).range(1..=net::MAX_SCAN_CONCURRENCY),
        );
    });
    ui.horizontal(|ui| {
        ui.checkbox(&mut o.throttle_interval_enabled, "Delay between requests:");
        ui.add_enabled(
            o.throttle_interval_enabled,
            egui::DragValue::new(&mut o.throttle_interval_millis)
                .range(0..=resource_pool::MAX_DELAY_MILLIS),
        );
        ui.label("milliseconds");
    });
    ui.add_enabled_ui(o.throttle_interval_enabled, |ui| delay_kind(ui, o));
    ui.checkbox(&mut o.auto_backoff, "Automatic throttling");
    ui.add_enabled_ui(o.auto_backoff, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut o.auto_backoff_after_429_status_returned, "429");
            ui.checkbox(&mut o.auto_backoff_after_503_status_returned, "503");
            ui.checkbox(&mut o.custom_auto_backoff_status_codes_enabled, "Other");
            let on = o.custom_auto_backoff_status_codes_enabled;
            codes_field(ui, on, &mut o.custom_auto_backoff_status_codes);
        });
    });
}

/// A new pool's name and settings.
pub(crate) fn pool_fields(ui: &mut Ui, pool: &mut NewPool) {
    ui.horizontal(|ui| {
        ui.label("Name:");
        ui.text_edit_singleline(&mut pool.name);
    });
    limit_fields(ui, pool);
}

/// A new pool as the wizards first offer it.
pub(crate) fn blank_pool(name: &str) -> NewPool {
    NewPool {
        name: name.to_string(),
        limit: net::DEFAULT_SCAN_CONCURRENCY,
        options: PoolOptions::default(),
    }
}

/// A name for a new pool and the button that makes it; the name when it was
/// pressed.
pub(crate) fn new_pool_button(ui: &mut Ui, id: egui::Id, label: &str) -> Option<String> {
    let mut name: String = ui.data(|d| d.get_temp(id)).unwrap_or_default();
    ui.add(
        egui::TextEdit::singleline(&mut name)
            .hint_text("name of a new pool")
            .desired_width(140.0),
    );
    let made = ui
        .button(label)
        .clicked()
        .then(|| std::mem::take(&mut name));
    ui.data_mut(|d| d.insert_temp(id, name));
    made
}

/// A new pool `name` with the settings of the one `from` names, or of an
/// attack's own pool.
pub(crate) fn pool_like(
    shared: &net::Shared,
    name: String,
    from: &webprobe_core::intruder_run::PoolConfig,
) -> NewPool {
    if let Some(from) = &from.name {
        let same = resource_pool::find_pool(shared, from);
        let same = same.unwrap_or_else(|| NewPool {
            name: String::new(),
            limit: shared.scan_cfg.concurrency(),
            options: PoolOptions {
                custom_pools: Vec::new(),
                ..resource_pool::pool_state(shared).options()
            },
        });
        return NewPool { name, ..same };
    }
    let mut pool = blank_pool(&name);
    pool.limit = from.max_concurrent;
    let o = &mut pool.options;
    o.concurrent_request_limit_enabled = true;
    o.throttle_interval_enabled = from.delay_enabled || from.increment_enabled;
    o.throttle_interval_millis = if from.delay_enabled { from.delay_ms } else { 0 };
    o.throttle_random_enabled = from.random && !from.increment_enabled;
    o.throttle_increment_enabled = from.increment_enabled;
    o.throttle_increment_millis = from.increment_ms;
    pool
}

/// The settings of a pool of the project; an edit counts at once,
/// for running attacks and scans too.
pub(crate) fn named_pool_fields(ui: &mut Ui, shared: &net::Shared, pool: &mut NewPool) {
    let before = pool.clone();
    limit_fields(ui, pool);
    if *pool != before {
        resource_pool::save_pool(shared, pool);
    }
}

/// The default pool or one of `pools`; None is the default one.
pub(crate) fn pool_choice(
    ui: &mut Ui,
    salt: impl std::hash::Hash + std::fmt::Debug,
    pools: &[NewPool],
    chosen: &mut Option<String>,
) {
    egui::ComboBox::from_id_salt(salt)
        .selected_text(chosen.as_deref().unwrap_or(DEFAULT_POOL_NAME))
        .show_ui(ui, |ui| {
            ui.selectable_value(chosen, None, DEFAULT_POOL_NAME);
            for p in pools {
                ui.selectable_value(chosen, Some(p.name.clone()), p.name.as_str());
            }
        });
}

/// New scan &gt; Resource pool.
pub(crate) fn new_scan_step(app: &mut App, ui: &mut Ui) {
    let pools = resource_pool::named_pools(&app.shared);
    ui.horizontal(|ui| {
        ui.radio_value(
            &mut app.dash.new_scan_new_pool,
            false,
            "Use existing resource pool:",
        );
        ui.add_enabled_ui(!app.dash.new_scan_new_pool, |ui| {
            pool_choice(
                ui,
                "new_scan_existing_pool",
                &pools,
                &mut app.dash.new_scan_existing_pool,
            );
        });
    });
    ui.radio_value(
        &mut app.dash.new_scan_new_pool,
        true,
        "Create new resource pool",
    );
    if app.dash.new_scan_new_pool {
        pool_fields(ui, &mut app.dash.new_scan_pool);
    }
}

/// The pool a New scan's task is assigned to, adding the new one to the
/// project first; true when it was added now.
pub(crate) fn new_scan_pool(app: &App) -> (Option<String>, bool) {
    if app.dash.new_scan_new_pool {
        let name = resource_pool::create_pool(&app.shared, app.dash.new_scan_pool.clone());
        return (Some(name), true);
    }
    let existing = app.dash.new_scan_existing_pool.clone();
    (
        existing.filter(|n| resource_pool::find_pool(&app.shared, n).is_some()),
        false,
    )
}

/// The pool a New live task saves with itself: the new one (added to the
/// project), the chosen one, or None for the default pool.
pub(crate) fn new_live_pool(app: &App) -> Option<NewPool> {
    let name = match &app.dash.new_live_pool {
        Some(pool) => resource_pool::create_pool(&app.shared, pool.clone()),
        None => app.dash.new_live_existing.clone()?,
    };
    resource_pool::find_pool(&app.shared, &name)
}

/// Settings &gt; Project &gt; Tasks: every pool with its running tasks, New...
/// and Delete, the selected named pool's settings and each task's pool.
pub(crate) fn settings_section(app: &App, ui: &mut Ui) {
    let shared = app.shared.clone();
    // (id, name, running, can be moved)
    let open: Vec<(u64, String, bool, bool)> = shared
        .tasks
        .lock()
        .iter()
        .filter(|t| t.state.is_open())
        .map(|t| {
            let scan = !matches!(t.kind, TaskKind::Agent(_));
            (t.id, t.name.clone(), t.state == TaskState::Running, scan)
        })
        .collect();
    let assigned: Vec<Option<String>> = open
        .iter()
        .map(|t| resource_pool::assigned_pool(&shared, t.0))
        .collect();
    let attacks = |pool: &str| {
        let runs = app.dash.attacks.entries.iter().map(|e| &e.run);
        runs.filter(|r| r.is_running() && r.settings.pool.name.as_deref() == Some(pool))
            .count()
    };
    let running = |pool: Option<&str>| {
        open.iter()
            .zip(&assigned)
            .filter(|(t, a)| t.2 && a.as_deref() == pool)
            .count()
            + attacks(pool.unwrap_or(DEFAULT_POOL_NAME))
    };
    let pools = resource_pool::named_pools(&shared);
    let selected_id = egui::Id::unique("tasks_page_pool");
    let name_id = egui::Id::unique("tasks_page_new_pool_name");
    let mut selected: Option<String> = ui
        .data(|d| d.get_temp::<Option<String>>(selected_id))
        .flatten()
        .filter(|n| pools.iter().any(|p| p.name == *n));

    let default = resource_pool::pool_state(&shared).options();
    let mut rows = vec![(
        None,
        row(
            DEFAULT_POOL_NAME,
            &default,
            running(None),
            shared.scan_cfg.concurrency(),
        ),
    )];
    rows.extend(pools.iter().map(|p| {
        let name = Some(p.name.clone());
        let count = running(Some(&p.name));
        (name, row(&p.name, &p.options, count, p.limit))
    }));
    egui::Grid::new("settings_pool_table")
        .striped(crate::ui_prefs::striped())
        .num_columns(TABLE_COLUMNS.len())
        .spacing([14.0, 3.0])
        .show(ui, |ui| {
            for head in TABLE_COLUMNS {
                ui.label(RichText::new(head).size(12.0).color(theme::ink_faint()));
            }
            ui.end_row();
            for (pool, cells) in &rows {
                for (i, value) in cells.iter().enumerate() {
                    let text = RichText::new(value).size(12.5).color(theme::ink());
                    if i == 0 {
                        if ui.selectable_label(selected == *pool, text).clicked() {
                            selected = pool.clone();
                        }
                    } else {
                        ui.label(text);
                    }
                }
                ui.end_row();
            }
        });
    ui.horizontal(|ui| {
        if let Some(name) = new_pool_button(ui, name_id, "New...") {
            selected = Some(resource_pool::create_pool(&shared, blank_pool(&name)));
        }
        let used = assigned.iter().any(|a| a.is_some() && *a == selected)
            || selected.as_deref().is_some_and(|name| attacks(name) > 0);
        if ui
            .add_enabled(selected.is_some() && !used, egui::Button::new("Delete"))
            .on_disabled_hover_text(
                "Select a named pool that no unfinished task or running attack uses",
            )
            .clicked()
            && let Some(name) = selected.take()
        {
            resource_pool::remove_pool(&shared, &name);
        }
    });
    if let Some(name) = &selected
        && let Some(mut pool) = resource_pool::find_pool(&shared, name)
    {
        named_pool_fields(ui, &shared, &mut pool);
    }
    ui.data_mut(|d| d.insert_temp(selected_id, selected));

    let live = net::live_tasks(&shared);
    for ((id, name, _, scan), pool) in open.iter().zip(&assigned) {
        // A live audit's batch takes its live task's pool each time.
        if !*scan || live.is_batch(*id) {
            continue;
        }
        let mut chosen = pool.clone();
        ui.horizontal(|ui| {
            ui.label(RichText::new(name).size(12.5).color(theme::ink()));
            pool_choice(ui, ("task_pool", *id), &pools, &mut chosen);
        });
        if chosen != *pool {
            resource_pool::assign_task(&shared, *id, chosen.as_deref());
        }
    }
    ui.add_space(8.0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pool_row_shows_the_pools_values() {
        let mut p = PoolOptions::default();
        assert_eq!(
            row(DEFAULT_POOL_NAME, &p, 2, 10),
            [
                "Default resource pool",
                "2",
                "10",
                "None",
                "No",
                "None",
                "Yes"
            ]
        );
        p.concurrent_request_limit_enabled = false;
        p.throttle_interval_enabled = true;
        p.throttle_random_enabled = true;
        p.auto_backoff = false;
        assert_eq!(
            row("Slow", &p, 0, 10),
            ["Slow", "0", "Unlimited", "500 ms", "Yes", "None", "No"]
        );
        p.throttle_increment_enabled = true;
        assert_eq!(
            row("Slow", &p, 0, 10),
            ["Slow", "0", "Unlimited", "500 ms", "No", "100 ms", "No"]
        );
    }

    #[test]
    fn a_new_scan_adds_its_new_pool_and_takes_only_a_listed_one() {
        let mut app = App::new(net::Shared::in_memory());
        app.dash.new_scan_new_pool = true;
        app.dash.new_scan_pool.name = "Slow".into();
        assert_eq!(new_scan_pool(&app), (Some("Slow".to_string()), true));
        app.dash.new_scan_new_pool = false;
        app.dash.new_scan_existing_pool = Some("Slow".into());
        assert_eq!(new_scan_pool(&app), (Some("Slow".to_string()), false));
        app.dash.new_scan_existing_pool = Some("gone".into());
        assert_eq!(new_scan_pool(&app), (None, false));
    }

    #[test]
    fn a_new_live_task_saves_the_pool_it_made_or_chose() {
        let mut app = App::new(net::Shared::in_memory());
        assert_eq!(new_live_pool(&app), None);
        app.dash.new_live_pool = Some(blank_pool("Live audit pool"));
        assert_eq!(new_live_pool(&app).unwrap().name, "Live audit pool");
        app.dash.new_live_pool = None;
        app.dash.new_live_existing = Some("Live audit pool".into());
        assert_eq!(new_live_pool(&app).unwrap().name, "Live audit pool");
        assert_eq!(resource_pool::named_pools(&app.shared).len(), 1);
    }

    #[test]
    fn a_scan_task_queued_with_a_pool_is_assigned_to_it_and_saves_it() {
        let shared = net::Shared::in_memory();
        resource_pool::create_pool(&shared, blank_pool("Slow"));
        webprobe_core::tasks::set_engine_paused(&shared, true);
        let mut settings = webprobe_core::tasks::TaskScanSettings::current(&shared);
        settings.pool = Some("Slow".into());
        let id = webprobe_core::tasks::enqueue_with(
            &shared,
            "audit",
            TaskKind::Audit(Vec::new()),
            settings,
        );
        assert_eq!(
            resource_pool::assigned_pool(&shared, id).as_deref(),
            Some("Slow")
        );
        let saved = webprobe_core::tasks::settings_of(&shared, id)
            .unwrap()
            .to_saved();
        assert_eq!(saved.pool_name.as_deref(), Some("Slow"));
        let back = webprobe_core::tasks::TaskScanSettings::from_saved(&saved);
        assert_eq!(back.pool.as_deref(), Some("Slow"));
        resource_pool::assign_task(&shared, id, None);
        let moved = webprobe_core::tasks::settings_of(&shared, id).unwrap();
        assert_eq!(moved.pool, None);
    }

    #[test]
    fn a_new_pool_starts_as_the_pool_the_attack_has() {
        let shared = net::Shared::in_memory();
        let mut own = webprobe_core::intruder_run::PoolConfig {
            max_concurrent: 3,
            increment_enabled: true,
            increment_ms: 20,
            ..Default::default()
        };
        let first = resource_pool::create_pool(&shared, pool_like(&shared, String::new(), &own));
        let pool = resource_pool::find_pool(&shared, &first).unwrap();
        assert_eq!(pool.limit, 3);
        // The second request waits 20 ms, the third 40, as in the attack.
        let waits = [1, 2].map(|n| pool.options.interval_at(n, 0.0).unwrap().as_millis());
        assert_eq!(waits, [20, 40]);
        own.name = Some(first.clone());
        let second = resource_pool::create_pool(&shared, pool_like(&shared, String::new(), &own));
        assert_ne!(first, second);
        let copy = resource_pool::find_pool(&shared, &second).unwrap();
        assert_eq!((copy.limit, copy.options), (pool.limit, pool.options));
    }
}
