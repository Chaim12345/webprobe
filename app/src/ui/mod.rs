// Split from ui.rs (L5, issue #35): ui/ is now a module directory.
use crate::App;
use crate::feedback;
use crate::intruder;
pub(crate) use crate::msgpane::sub_tabs;
pub use crate::nav::Tab;
use crate::net;
/// Burp's Host column: scheme://host, with the port only when it is not the
/// scheme default.
pub(crate) use crate::net::history_host;
pub(crate) use crate::reqfmt::{links_in_response, request_for_tools, update_content_length};
use crate::scan;
use crate::table;
use crate::theme::{self, c};
pub(crate) use crate::timefmt::{history_time, time_of_day};
use crate::util;
use eframe::egui::{self, RichText, Ui};
use std::sync::atomic::Ordering;

pub(crate) mod history;
pub(crate) mod menus;
pub(crate) mod settings_menu;
pub(crate) use history::*;

mod proxy;
pub(crate) use proxy::*;

mod scanner;
pub(crate) use scanner::*;

mod intruder_tab;
pub(crate) use intruder_tab::*;

mod repeater;
mod repeater_layout;
pub(crate) use repeater::*;

mod decoder;
mod decoder_part;
pub(crate) use decoder::*;

mod actions;
pub(crate) use actions::*;

mod widgets;
pub(crate) use widgets::*;

mod windows;
pub(crate) use windows::*;

mod target;
pub(crate) use target::*;

mod views;
pub(crate) use views::*;

mod search;
pub(crate) use search::*;

mod held_menu;
pub(crate) mod title_bar;
mod tool_tabs;
pub(crate) mod view_commands;

#[cfg(test)]
mod authz_tests;
#[cfg(test)]
mod frame_cost;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod tls_column_tests;

/// Burp's 13 top-level tools, in Burp's order (live 52685 window), and
/// after them its Locator (2026.12) and WebProbe's API client.
const TABS: [(&str, Tab); 15] = [
    ("Dashboard", Tab::Dashboard),
    ("Target", Tab::Target),
    ("Proxy", Tab::Proxy),
    ("Intruder", Tab::Intruder),
    ("Repeater", Tab::Repeater),
    ("Collaborator", Tab::Collaborator),
    ("Sequencer", Tab::Sequencer),
    ("Decoder", Tab::Decoder),
    ("Comparer", Tab::Comparer),
    ("Logger", Tab::Logger),
    ("Organizer", Tab::Organizer),
    ("Extensions", Tab::Extensions),
    ("Discover", Tab::Discover),
    ("Locator", Tab::Search),
    ("API", Tab::Api),
];

/// The tool tabs' names in Burp's order: what a saved tab order names.
pub fn tab_names() -> Vec<&'static str> {
    TABS.iter().map(|(name, _)| *name).collect()
}

/// The tool tab named `name` (as in the tab row), for the startup tab.
pub fn tab_by_name(name: &str) -> Option<Tab> {
    TABS.iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, t)| *t)
}

/// Whether a title `width` wide, centred in `bar`, clears the menus that
/// end at `menus_right` (with a gap) and the bar's own edges.
fn title_fits(bar: egui::Rect, menus_right: f32, width: f32) -> bool {
    let left = bar.center().x - width / 2.0;
    left >= menus_right + 16.0 && left + width <= bar.right() - 16.0
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let ctx = &ui.ctx().clone();
    // The clipboard history comes before any text field: it takes the keys and
    // gives the field the paste. When it is open, also before the shortcuts.
    let listed = app.shell.clipboard.is_open();
    if listed {
        crate::clipboard_history::window(app, ctx);
    }
    // M-06: key capture for the hotkey settings table comes first, so the
    // pressed chord becomes a binding instead of firing a command.
    if app.shell.hotkey_capture.is_some() {
        match crate::shortcuts::capture(ctx) {
            crate::shortcuts::Capture::Idle => {}
            crate::shortcuts::Capture::Cancelled => {
                app.shell.hotkey_capture = None;
                app.shell.hotkey_notice = None;
            }
            crate::shortcuts::Capture::Chord(chord) => {
                let idx = app.shell.hotkey_capture.take().unwrap_or(0);
                let label = crate::shortcuts::ACTIONS
                    .get(idx)
                    .map(|d| d.label)
                    .unwrap_or("hotkey");
                let shown = chord.format();
                match app.shell.shortcuts.set(idx, Some(chord)) {
                    Ok(()) => {
                        app.shell.hotkey_notice = None;
                        match app.shell.shortcuts.save() {
                            Ok(()) => feedback::toast(
                                feedback::Level::Success,
                                format!("{label}: {shown}"),
                            ),
                            Err(e) => app.shell.hotkey_notice = Some(e),
                        }
                    }
                    Err(e) => {
                        // Refused duplicate: keep the table as it was.
                        app.shell.hotkey_notice = Some(e);
                    }
                }
            }
        }
    } else {
        // "Explain selected text": the selection an editor handed over.
        if let Some(picked) = crate::msgpane::take_explain() {
            app.ai.input = format!("Explain this:\n\n{picked}");
            app.tab = Tab::BurpAi;
        }
        // An editor hotkey no editor took last frame is dropped.
        crate::msgpane::request_command(None);
        for idx in app.shell.shortcuts.handle(ctx) {
            run_shortcut(app, idx);
        }
    }
    if !listed {
        crate::clipboard_history::window(app, ctx);
    }
    // Quick search, the command palette and the Settings window are drawn
    // above every tab.
    crate::quick_search::window(app, ctx);
    if let Some(idx) =
        crate::shortcuts::palette_ui(&mut app.shell.palette, &mut app.shell.shortcuts, ctx)
    {
        run_shortcut(app, idx);
    }
    // Before the tabs are drawn: what the Locator's searches have found.
    let now = ctx.input(|i| i.time);
    let in_front = app.tab == Tab::Search;
    let here = app.tab;
    app.shell.arrivals.retain(|tab| *tab != here);
    let had_news = app.search.has_news();
    app.search.frame(&app.shared, in_front, now);
    let nowhere =
        crate::ui_prefs::tab_hidden("Locator") && !crate::ui_prefs::toolbar_shown("Search");
    if app.search.has_news() && !had_news && nowhere {
        // Neither the tab nor its button is there to be marked.
        feedback::toast(
            feedback::Level::Info,
            "A watched search has new matches: WebProbe menu > Locator",
        );
    }
    // What the Settings pages' choices watch for, once a frame.
    crate::tool_pages::frame(app, ctx);
    settings_window(app, ctx);
    crate::ui::menus::project_window(app, ctx);
    crate::ui::menus::burp_items_window(app, ctx);
    settings_menu::windows(app, ctx);
    crate::repeater_ops::paste_file_window(app, ctx);
    crate::conversion_tags_ui::preview_window(ctx);
    crate::conversion_tags_ui::own_tags_window(app, ctx);
    crate::ui::menus::burp_project_window(app, ctx);
    crate::ui::menus::burp_export_window(app, ctx);
    crate::help_guides::window(ctx);
    crate::intruder_ui::attack_config::window(app, ctx);
    crate::project_start::window(app, ctx);
    crate::convert_offer::window(app, ctx);
    // Toasts are drawn once, by App::ui after this function returns, so
    // they sit above everything (drawing them here too doubled every toast's
    // widget ids).

    // P-01: Burp's menu row sits above the tab row. Only items that do
    // something real are here; the rest of Burp's menus arrive with their
    // features (P-03 Settings, D-06 issues, K-03 extensions).
    let mut title_action = None;
    egui::Panel::top("menu_bar")
        .exact_size(26.0)
        .frame(
            egui::Frame::default()
                .fill(theme::chrome_alt())
                .inner_margin(egui::Margin::symmetric(6, 2)),
        )
        .show(ui, |ui| {
            egui::MenuBar::new().ui(ui, |ui| {
                // Menu contents follow build 52685: Burp (Zc6t), Project (Zpn_),
                // Intruder (Zcur), Repeater (Zcu0), View (Zupi), Help (Zup4).
                // Items WebProbe has no backend for are shown disabled, not
                // pretended away.
                let off = |ui: &mut Ui, label: &str| {
                    ui.add_enabled(false, egui::Button::new(label));
                };
                ui.menu_button("WebProbe", |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    ui.spacing_mut().button_padding.y = 4.0;
                    if ui.button("Locator").clicked() {
                        app.tab = Tab::Search;
                        ui.close();
                    }
                    if ui.button("Settings").clicked() {
                        app.shell.settings_open = true;
                        ui.close();
                    }
                    if ui.button("Configuration library").clicked() {
                        app.shell.settings_open = true;
                        app.shell.settings_help = SettingsPane::ConfigurationLibrary;
                        ui.close();
                    }
                    ui.menu_button("User settings", settings_menu::user_settings_menu);
                    ui.separator();
                    off(ui, "WebProbe Infiltrator");
                    if ui.button("WebProbe Clickbandit").clicked() {
                        app.eng.clickbandit.open();
                        ui.close();
                    }
                    if ui.button("WebProbe Collaborator client").clicked() {
                        app.tab = Tab::Collaborator;
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Restart").clicked() {
                        settings_menu::choose(ui.ctx(), settings_menu::Command::Restart);
                        ui.close();
                    }
                    if ui.button("Exit").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
                ui.menu_button("Project", |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    ui.spacing_mut().button_padding.y = 4.0;
                    if ui.button("New temporary project").clicked() {
                        if let Err(e) = crate::project_start::new_project(app, None) {
                            feedback::toast(feedback::Level::Error, e);
                        }
                        ui.close();
                    }
                    if ui.button("New or open project\u{2026}").clicked() {
                        app.proj.chooser.open = true;
                        app.proj.chooser.at_start = false;
                        ui.close();
                    }
                    let recent = crate::project_start::recent_projects(ui.ctx());
                    ui.add_enabled_ui(!recent.is_empty(), |ui| {
                        ui.menu_button("Open recent project", |ui| {
                            for (p, exists) in recent.iter() {
                                if ui
                                    .add_enabled(*exists, egui::Button::new(p.clone()))
                                    .clicked()
                                {
                                    if let Err(e) = crate::project_start::open_in_background(app, p)
                                    {
                                        feedback::toast(feedback::Level::Error, e);
                                    }
                                    ui.close();
                                }
                            }
                        });
                    });
                    ui.separator();
                    ui.menu_button("Project settings", settings_menu::project_settings_menu);
                    off(ui, "Rename");
                    if ui.button("Save copy").clicked() {
                        crate::ui::menus::save_project_copy(app);
                        ui.close();
                    }
                    if ui.button("Import project file").clicked() {
                        ui.data_mut(|d| d.insert_temp(crate::ui::menus::project_window_id(), true));
                        ui.close();
                    }
                    if ui
                        .button("Import Burp project file (.burp)\u{2026}")
                        .clicked()
                    {
                        ui.data_mut(|d| {
                            d.insert_temp(crate::ui::menus::burp_project_window_id(), true)
                        });
                        ui.close();
                    }
                    if ui
                        .button("Export as Burp project file (.burp)\u{2026}")
                        .clicked()
                    {
                        ui.data_mut(|d| {
                            // The base starts from the project's origin again.
                            d.remove::<String>(egui::Id::unique("burp_project_export_base"));
                            d.insert_temp(crate::ui::menus::burp_export_window_id(), true)
                        });
                        ui.close();
                    }
                    if ui.button("Import Burp items (XML)").clicked() {
                        ui.data_mut(|d| {
                            d.insert_temp(crate::ui::menus::burp_items_window_id(), true)
                        });
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Project file\u{2026}").clicked() {
                        ui.data_mut(|d| d.insert_temp(crate::ui::menus::project_window_id(), true));
                        ui.close();
                    }
                });
                ui.menu_button("Intruder", |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    ui.spacing_mut().button_padding.y = 4.0;
                    crate::ui::menus::intruder_menu(app, ui);
                });
                ui.menu_button("Repeater", |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    ui.spacing_mut().button_padding.y = 4.0;
                    crate::ui::menus::repeater_menu(app, ui);
                });
                ui.menu_button("View", |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    ui.spacing_mut().button_padding.y = 4.0;
                    // Burp: "Restore default tab layout", then the tools
                    // alphabetically (theme lives in Settings > Appearance).
                    if ui.button("Restore default tab layout").clicked() {
                        app.tab = Tab::Dashboard;
                        app.shell.tab_order.reset();
                        app.shell.tab_order.save(&tab_names());
                        ui.close();
                    }
                    ui.separator();
                    let mut names: Vec<(&str, Tab)> = TABS.to_vec();
                    names.sort_by_key(|(n, _)| *n);
                    for (name, tab) in names {
                        if ui.button(name).clicked() {
                            app.tab = tab;
                            ui.close();
                        }
                    }
                });
                // F-19: Burp 2026.11's title bar shows the open project and
                // switches it from there; the title names the project by its
                // stem, "Temporary project" while the session has no file.
                // The user's title format (Settings > Appearance); an empty
                // one hides the title.
                let title =
                    crate::ui_prefs::title(&crate::ui::title_bar::project_display_name(&app.proj));
                let mut full = ui.max_rect();
                let help = ui.menu_button("Help", |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    ui.spacing_mut().button_padding.y = 4.0;
                    crate::ui::menus::help_menu(app, ui);
                });
                // The project title sits in the middle of the bar, and is
                // only painted when it clears the menus on its left (#379).
                // Clicking it opens the project switcher (F-19).
                let (search_left, search) = crate::ui::title_bar::search_box(
                    ui,
                    &app.shell.shortcuts,
                    full,
                    help.response.rect.right(),
                );
                let middle = full.center().x;
                full.max.x = search_left;
                let (actions_left, action) = crate::ui::title_bar::actions(
                    ui,
                    &app.shell.shortcuts,
                    full,
                    help.response.rect.right(),
                );
                title_action = action.or(search);
                // The title stays in the middle of the whole bar.
                full.max.x = 2.0 * middle - full.min.x;
                let galley = title.map(|title| {
                    ui.painter().layout_no_wrap(
                        title,
                        egui::FontId::proportional(12.5),
                        theme::ink_dim(),
                    )
                });
                if let Some(galley) = galley
                    && title_fits(full, help.response.rect.right(), galley.size().x)
                    && full.center().x + galley.size().x / 2.0 + 16.0 <= actions_left
                {
                    let at = egui::pos2(
                        full.center().x - galley.size().x / 2.0,
                        full.center().y - galley.size().y / 2.0,
                    );
                    let rect = egui::Rect::from_min_size(at, galley.size());
                    let hit = ui.interact(
                        rect,
                        egui::Id::unique("title_project"),
                        egui::Sense::click(),
                    );
                    let ink = if hit.hovered() {
                        theme::ink()
                    } else {
                        theme::ink_dim()
                    };
                    ui.painter().galley(at, galley, ink);
                    if hit.hovered() {
                        ui.painter().line_segment(
                            [rect.left_bottom(), rect.right_bottom()],
                            egui::Stroke::new(1.0, ink),
                        );
                    }
                    egui::Popup::menu(&hit).show(|ui| crate::ui::title_bar::switcher_menu(app, ui));
                }
            });
        });

    if let Some(idx) = title_action {
        run_shortcut(app, idx);
    }

    tool_tabs::row(app, ui);

    // Status bar, as Burp draws it: "Event log" and "All issues" on the left,
    // the memory gauge on the right. WebProbe adds the listener and intercept
    // state in the same muted style, because there is no title-bar for them.
    // The whole bar can be hidden (Settings > Appearance).
    let status_style = crate::ui_prefs::with(|p| p.status_bar.clone());
    if !crate::ui_prefs::with(|p| p.hide_status_bar) {
        // At the bottom, or under the tool tabs (Settings > Appearance).
        let panel = if status_style.at_top {
            egui::Panel::top("status_bar")
        } else {
            egui::Panel::bottom("status_bar")
        };
        panel
            .exact_size(status_style.height)
            .frame(
                egui::Frame::default()
                    .fill(theme::chrome())
                    .inner_margin(egui::Margin::symmetric(8, 3)),
            )
            .show(ui, |ui| {
                let r = ui.max_rect();
                ui.painter().hline(
                    r.x_range(),
                    if status_style.at_top {
                        r.bottom() + 3.0
                    } else {
                        r.top() - 3.0
                    },
                    egui::Stroke::new(1.0, theme::line()),
                );
                ui.horizontal_centered(|ui| {
                    let link = |ui: &mut Ui, t: &str| {
                        ui.add(
                            egui::Button::new(RichText::new(t).size(12.5).color(theme::ink()))
                                .frame(false)
                                .min_size(egui::vec2(0.0, 24.0)),
                        )
                        .clicked()
                    };
                    // Each item can be hidden (Settings > Appearance).
                    let shown = crate::ui_prefs::status_shown;
                    ui.add_space(6.0);
                    if shown("Event log") && link(ui, "Event log") {
                        app.shell.event_log_open = !app.shell.event_log_open;
                    }
                    ui.add_space(14.0);
                    if shown("All issues") && link(ui, "All issues") {
                        app.tab = Tab::Scanner;
                    }
                    let on = app.shared.intercept.on.load(Ordering::SeqCst);
                    let waiting = app.shared.count_waiting();
                    let port = app.shared.listen.proxy_port.load(Ordering::SeqCst);
                    let (busy, done, scan_total) = (
                        app.shared.scan.is_busy(),
                        app.shared.scan.run().done.load(Ordering::SeqCst),
                        app.shared.scan.run().total.load(Ordering::SeqCst),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(8.0);
                        if status_style.clock {
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            let hm = crate::timefmt::clock(now);
                            ui.label(RichText::new(hm).size(12.5).color(theme::ink_dim()));
                            ui.add_space(14.0);
                            // Repaint when the minute turns.
                            ui.ctx()
                                .request_repaint_after(std::time::Duration::from_secs(
                                    60 - now % 60,
                                ));
                        }
                        if shown("Memory") {
                            let (used, total) = memory_usage(app);
                            let (bar, _) =
                                ui.allocate_exact_size(egui::vec2(48.0, 6.0), egui::Sense::hover());
                            ui.painter().rect_filled(bar, 3.0, theme::line());
                            let frac = if total > 0.0 {
                                (used / total).clamp(0.02, 1.0)
                            } else {
                                0.0
                            };
                            ui.painter().rect_filled(
                                egui::Rect::from_min_size(
                                    bar.min,
                                    egui::vec2(bar.width() * frac as f32, bar.height()),
                                ),
                                3.0,
                                c(0x5384B2),
                            );
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new(format!(
                                    "Memory: {:.1}MB of {:.2}GB",
                                    used,
                                    total / 1024.0
                                ))
                                .size(12.5)
                                .color(theme::ink_dim()),
                            );
                            ui.label(
                                RichText::new(theme::icon::INFO)
                                    .size(14.0)
                                    .color(theme::ink_dim()),
                            );
                            ui.add_space(18.0);
                        }
                        if shown("Scan") && (busy || scan_total > 0) {
                            ui.label(
                                RichText::new(format!("Scan {done}/{scan_total}"))
                                    .size(12.0)
                                    .color(if busy {
                                        theme::accent()
                                    } else {
                                        theme::ink_hint()
                                    }),
                            );
                            ui.add_space(12.0);
                        }
                        if waiting > 0 {
                            ui.label(
                                RichText::new(format!("{waiting} held"))
                                    .size(12.0)
                                    .color(crate::theme::warn()),
                            );
                            ui.add_space(12.0);
                        }
                        let listening = app.shared.listen.running.load(Ordering::SeqCst);
                        if shown("Proxy") {
                            ui.label(
                                RichText::new(if listening {
                                    format!(
                                        "Proxy 127.0.0.1:{port} \u{00B7} intercept {}",
                                        if on { "on" } else { "off" }
                                    )
                                } else {
                                    // The listener failed to bind (port in use) or is
                                    // restarting: do not claim the address is live.
                                    format!("Proxy 127.0.0.1:{port} \u{00B7} not listening")
                                })
                                .size(12.0)
                                .color(if !listening {
                                    crate::theme::warn()
                                } else if on {
                                    theme::accent()
                                } else {
                                    theme::ink_hint()
                                }),
                            );
                        }
                    });
                });
            });
    }
    // After the bars: it stands between them.
    tool_tabs::column(app, ui);

    event_log_window(app, ctx);
    history_menu_windows(app, ctx);
    site_map_windows(app, ctx);

    // The space around the tools (Settings > Appearance).
    let margin = crate::ui_prefs::with(|p| p.layout.content_margin).round() as i8;
    egui::CentralPanel::default()
        .frame(
            egui::Frame::default()
                .fill(theme::surface())
                .inner_margin(egui::Margin::same(margin)),
        )
        .show(ui, |ui| match app.tab {
            Tab::Dashboard => dashboard(app, ui),
            Tab::Target => target(app, ui),
            Tab::Proxy => proxy(app, ui),
            Tab::Scanner => scanner(app, ui),
            Tab::Intruder => intruder(app, ui),
            Tab::Repeater => repeater(app, ui),
            // The analysis results run past one screen: the tab scrolls.
            Tab::Sequencer => {
                egui::ScrollArea::vertical()
                    .id_salt("sequencer_tab")
                    .auto_shrink([false, false])
                    .show(ui, |ui| crate::sequencer_ui::sequencer(app, ui));
            }
            Tab::Comparer => comparer(app, ui),
            Tab::Logger => logger_view(app, ui),
            Tab::Organizer => organizer_view(app, ui),
            Tab::Sessions => crate::sessions_ui::sessions(app, ui),
            Tab::Decoder => decoder(app, ui),
            Tab::Search => search_view(app, ui),
            Tab::Collaborator => {
                let shared = &app.shared;
                let mut state = app.collab_state.lock();
                crate::collaborator_ui::show(&mut state, ui, shared)
            }
            Tab::Extensions => crate::extensions_ui::extensions(app, ui),
            Tab::BurpAi => burp_ai(app, ui),
            Tab::Discover => discover(app, ui),
            Tab::Api => api_tab(app, ui),
        });
}
