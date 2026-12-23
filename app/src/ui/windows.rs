// Split from ui.rs (L5, issue #35). Item bodies unchanged; visibility
pub use crate::nav::SettingsPane;
// promoted to pub(crate) where siblings across the split need access.

use super::*;
use crate::dash_view::DashCard;
use crate::dialog::WindowExt as _;

pub(crate) fn settings_window(app: &mut App, ctx: &egui::Context) {
    // Report, Find results, Discover content and crash-recovery windows
    // (engagement.rs); drawn here because this runs every frame on any tab.
    crate::engagement::windows(app, ctx);
    // NX-16: the GraphQL window hands back what needs a tab.
    match crate::graphql_ui::window(app, ctx) {
        Some(crate::graphql_ui::TabRequest::Repeater(entries)) => {
            entries.iter().for_each(|e| send_entry_to_repeater(app, e));
        }
        Some(crate::graphql_ui::TabRequest::Intruder(entries)) => {
            entries.iter().for_each(|e| send_entry_to_intruder(app, e));
        }
        None => {}
    }
    crate::settings_dialog::window(app, ctx);
}

/// Process memory in MB and machine memory in MB (sysinfo), refreshed at most
/// every two seconds.
pub(crate) fn memory_usage(app: &mut App) -> (f64, f64) {
    let now = std::time::Instant::now();
    if app
        .diag
        .mem_at
        .map(|t| now.duration_since(t).as_secs_f32() > 2.0)
        .unwrap_or(true)
    {
        let mut sys = sysinfo::System::new();
        sys.refresh_memory();
        let pid = sysinfo::Pid::from_u32(std::process::id());
        sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]), true);
        let used = sys
            .process(pid)
            .map(|p| p.memory() as f64 / 1_048_576.0)
            .unwrap_or(0.0);
        app.diag.mem = (used, sys.total_memory() as f64 / 1_048_576.0);
        app.diag.mem_at = Some(now);
    }
    app.diag.mem
}

pub use crate::event_log_view::EventLogView;

/// #1336 item 1: whether an event is a Dashboard card's own, as Burp scopes
/// a task's Event log (the status bar's window shows every event).
fn card_has_event(card: DashCard, e: &crate::net::EventRecord) -> bool {
    match (card, e.task) {
        (DashCard::Task(c), Some(t)) => c == t,
        (DashCard::Direct, Some(0)) => true,
        (DashCard::Audit | DashCard::Crawl, None) => e.source == "Scanner",
        _ => false,
    }
}

/// #1336 items 1 and 2: Burp's Event log table, Time / Type / Source /
/// Message, newest first, with the type filter, the search box, sorting
/// and the selected event's detail under the table.
pub(crate) fn event_log_table(
    ui: &mut Ui,
    salt: &str,
    shared: &crate::net::Shared,
    card: Option<DashCard>,
    view: &mut EventLogView,
) {
    use crate::net::EventType;
    ui.horizontal(|ui| {
        ui.label(RichText::new("Type:").size(12.5).color(theme::ink_dim()));
        for t in EventType::ALL {
            ui.checkbox(&mut view.types[t.index()], t.label());
        }
    });
    let shown_for = (
        crate::net::event_log_version(shared),
        egui::Id::unique(card),
        view.types,
        view.table.filter.clone(),
        view.table.sort_col,
        view.table.sort_asc,
    );
    if view.rows_for.as_ref() != Some(&shown_for) {
        let mut events = crate::net::event_log_rows(shared);
        events.retain(|e| card.is_none_or(|card| card_has_event(card, e)));
        view.any = !events.is_empty();
        events.retain(|e| view.types[e.kind.index()]);
        events.reverse();
        let mut rows = table::filter_rows(&events, &view.table, |e| {
            format!("{} {} {}", e.kind.label(), e.source, e.message)
        });
        table::sort_rows(&mut rows, &view.table, |e, col| match col {
            0 => format!("{:020}{:020}", e.ts, e.n),
            1 => e.kind.label().to_string(),
            2 => e.source.to_string(),
            _ => e.message.clone(),
        });
        view.rows = std::sync::Arc::new(rows);
        view.rows_for = Some(shown_for);
    }
    let (rows, any) = (view.rows.clone(), view.any);
    let columns = [
        table::Column::new("Time", 140.0),
        table::Column::new("Type", 70.0),
        table::Column::new("Source", 90.0),
        table::Column::new("Message", 520.0),
    ];
    let mut selected = view.sel;
    table::keyboard_select(
        ui.ctx(),
        &rows[..],
        &mut selected,
        &mut view.table,
        20,
        |e| e.n,
    );
    let table_h = if selected.is_some() {
        (ui.available_height() * 0.6).max(120.0)
    } else {
        ui.available_height() - 10.0
    };
    let row_h = theme::appearance().1.row_height();
    egui::ScrollArea::vertical()
        .id_salt(salt)
        .max_height(table_h.max(120.0))
        .show(ui, |ui| {
            table::data_table(
                ui,
                salt,
                &columns,
                &rows,
                &mut view.table,
                row_h,
                |e, ui| {
                    if selected == Some(e.n) {
                        let rr = egui::Rect::from_min_size(
                            ui.cursor().min,
                            egui::vec2(ui.available_width(), row_h),
                        );
                        ui.painter().rect_filled(rr, 0.0, theme::selection_bg());
                    }
                    let colour = match e.kind {
                        EventType::Critical | EventType::Error => Some(crate::theme::bad()),
                        _ => Some(theme::ink_dim()),
                    };
                    let row = ui
                        .horizontal(|ui| {
                            for (k, cell) in [
                                crate::timefmt::history_time(e.ts),
                                e.kind.label().to_string(),
                                e.source.to_string(),
                                e.message.clone(),
                            ]
                            .into_iter()
                            .enumerate()
                            {
                                let c = if k == 1 {
                                    colour
                                } else {
                                    Some(theme::ink_dim())
                                };
                                table::cell(ui, &columns[k], cell, c, row_h);
                            }
                        })
                        .response
                        .interact(egui::Sense::click());
                    if row.clicked() {
                        selected = Some(e.n);
                    }
                    row.context_menu(|ui| {
                        if ui.button("Copy message").clicked() {
                            ui.ctx().copy_text(e.message.clone());
                            ui.close();
                        }
                        ui.separator();
                        crate::table::copy_menu(ui);
                    });
                },
            );
            if rows.is_empty() {
                hint(
                    ui,
                    if any {
                        "No events match the filter."
                    } else {
                        "Nothing logged yet."
                    },
                );
            }
        });
    view.sel = selected;
    // Burp's Event detail panel: the selected event in full.
    let Some(n) = selected else { return };
    let Some(e) = rows.iter().find(|e| e.n == n) else {
        return;
    };
    ui.add_space(4.0);
    ui.separator();
    ui.label(
        RichText::new(format!(
            "{}  ·  {}  ·  {}",
            crate::timefmt::history_time(e.ts),
            e.kind.label(),
            e.source
        ))
        .size(12.5)
        .color(theme::ink_faint()),
    );
    let mut text = e.message.clone();
    egui::ScrollArea::vertical()
        .id_salt((salt, "detail"))
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut text)
                    .desired_width(f32::INFINITY)
                    .font(egui::TextStyle::Monospace)
                    .interactive(true),
            );
        });
}

/// Burp's Event log: a window listing the application log, newest first
/// (the project-level view: every task's events).
pub(crate) fn event_log_window(app: &mut App, ctx: &egui::Context) {
    if !app.shell.event_log_open {
        return;
    }
    let mut open = true;
    // A log kept open beside the work: a floating panel.
    crate::dialog::panel("Event log")
        .default_pos(crate::theme::window_pos(ctx))
        .default_size(egui::vec2(820.0, 380.0))
        .show_panel(ctx, &mut open, |ui| {
            let view = &mut app.shell.event_log;
            event_log_table(ui, "event_log", &app.shared, None, view);
        });
    if !open {
        app.shell.event_log_open = false;
    }
}

/// Burp's Search (top-right magnifier / Burp > Search) opens in its own window.
pub(crate) fn search_window(app: &mut App, ctx: &egui::Context) {
    if !app.search.open {
        return;
    }
    let mut open = true;
    // A tool window kept open beside the work: a floating panel.
    crate::dialog::panel("Search")
        .default_pos(crate::theme::window_pos(ctx))
        .default_size(egui::vec2(820.0, 520.0))
        .show_panel(ctx, &mut open, |ui| search_view(app, ui));
    if !open {
        app.search.open = false;
    }
}
