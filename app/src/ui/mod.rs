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
use crate::tab_order::{TabDrop, tab_drop_index};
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
pub(crate) use repeater::*;

mod decoder;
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

pub(crate) mod title_bar;

#[cfg(test)]
mod authz_tests;
#[cfg(test)]
mod frame_cost;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tls_column_tests;

/// Burp's 13 top-level tools, in Burp's order (live 52685 window), and
/// WebProbe's API client after them.
const TABS: [(&str, Tab); 14] = [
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

/// Width the right-hand utilities of the tool bar take (the AI pill, four
/// icon buttons, their gaps and margins), reserved before tabs are laid out.
const UTILITIES_WIDTH: f32 = 290.0;
/// Width of the "»" button that holds the tabs that did not fit.
const OVERFLOW_WIDTH: f32 = 34.0;

/// How many of the tabs, with these widths, fit in `room`. When not all do,
/// the "»" button's width comes out of the room first.
fn tabs_that_fit(widths: &[f32], room: f32) -> usize {
    let all: f32 = widths.iter().sum();
    if all <= room {
        return widths.len();
    }
    let mut used = OVERFLOW_WIDTH;
    let mut shown = 0;
    for w in widths {
        if used + w > room {
            break;
        }
        used += w;
        shown += 1;
    }
    shown
}

/// Whether a title `width` wide, centred in `bar`, clears the menus that
/// end at `menus_right` (with a gap) and the bar's own edges.
fn title_fits(bar: egui::Rect, menus_right: f32, width: f32) -> bool {
    let left = bar.center().x - width / 2.0;
    left >= menus_right + 16.0 && left + width <= bar.right() - 16.0
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let ctx = &ui.ctx().clone();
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
    // Quick search, the command palette and the Settings window are drawn
    // above every tab.
    crate::quick_search::window(app, ctx);
    if let Some(idx) =
        crate::shortcuts::palette_ui(&mut app.shell.palette, &mut app.shell.shortcuts, ctx)
    {
        run_shortcut(app, idx);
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
                    if ui.button("Search").clicked() {
                        app.search.open = true;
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
                    off(ui, "WebProbe Clickbandit");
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

    // The tool tab row's look (Settings > Appearance).
    let tabs_style = crate::ui_prefs::with(|p| p.tool_tabs.clone());
    egui::Panel::top("main_bar")
        .exact_size(tabs_style.row_height)
        .frame(
            egui::Frame::default()
                .fill(theme::surface())
                .inner_margin(egui::Margin::symmetric(0, 0)),
        )
        .show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                // Burp's tool tabs: plain labels, orange[1] underline on the
                // active one, no branding in the row.
                // Tabs that do not fit beside the utilities go to a "»"
                // menu (#379): measured first, so the utilities never
                // overlap them.
                // In the user's order: a tab is dragged to a new place.
                let order = app.shell.tab_order.indices(TABS.len());
                // Tabs the user hid (Settings > Appearance) leave the row;
                // `full_pos` maps a shown tab back to its place in the full
                // order, which is what a drag moves.
                let full_pos: Vec<usize> = (0..order.len())
                    .filter(|k| !crate::ui_prefs::tab_hidden(TABS[order[*k]].0))
                    .collect();
                let ordered: Vec<(&str, Tab)> = full_pos.iter().map(|k| TABS[order[*k]]).collect();
                let mut rects = Vec::with_capacity(ordered.len());
                let galleys: Vec<_> = ordered
                    .iter()
                    .map(|(name, tab)| {
                        // The user's own name for the tab, if any.
                        ui.painter().layout_no_wrap(
                            crate::ui_prefs::tab_label(name),
                            egui::FontId::proportional(tabs_style.font_size),
                            theme::tab_label_ink(app.tab == *tab),
                        )
                    })
                    .collect();
                let widths: Vec<f32> = galleys
                    .iter()
                    .map(|g| g.size().x + 2.0 * tabs_style.padding)
                    .collect();
                let shown = tabs_that_fit(&widths, ui.available_width() - UTILITIES_WIDTH);
                for (index, (name, tab)) in ordered.iter().enumerate().take(shown) {
                    let sel = app.tab == *tab;
                    let galley = galleys[index].clone();
                    let (rect, resp) = ui.allocate_exact_size(
                        egui::vec2(widths[index], tabs_style.row_height),
                        egui::Sense::click_and_drag(),
                    );
                    rects.push(rect);
                    if resp.drag_started() {
                        app.shell.tab_order.drag_from = Some(index);
                    }
                    // Painted by hand, so name it for accessibility / UI automation.
                    resp.widget_info(|| {
                        egui::WidgetInfo::selected(egui::accesskit::Role::Tab, true, sel, *name)
                    });
                    if resp.hovered() && !sel && tabs_style.hover_highlight {
                        ui.painter().rect_filled(rect, 0.0, theme::tab_hover());
                    }
                    ui.painter().galley(
                        egui::pos2(
                            rect.left() + tabs_style.padding + 0.5,
                            rect.center().y - galley.size().y / 2.0,
                        ),
                        galley,
                        theme::tab_label_ink(sel),
                    );
                    let thick = theme::tab_underline();
                    if sel && thick > 0.0 {
                        let y = theme::tab_underline_y(rect, thick);
                        ui.painter().line_segment(
                            [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
                            egui::Stroke::new(thick, theme::accent_strong()),
                        );
                    }
                    if resp.clicked() {
                        app.tab = *tab;
                    }
                }
                let mut overflow_rect: Option<egui::Rect> = None;
                let mut overflow_rows: Vec<(usize, egui::Rect)> = Vec::new();
                let mut menu_rect: Option<egui::Rect> = None;
                if shown < ordered.len() {
                    let hidden_selected = ordered[shown..].iter().any(|(_, t)| app.tab == *t);
                    let drag_from = app.shell.tab_order.drag_from;
                    let pointer = crate::widgets::tab_drag::drag_pointer(ui);
                    let more = ui
                        .add(egui::Button::new(
                            RichText::new("\u{bb}")
                                .size(15.0)
                                .strong()
                                .color(theme::ink()),
                        ))
                        .on_hover_text("More tools");
                    // menu_button opens only on click, and a drag starts with a
                    // press outside the popup, which closes it. While the pointer
                    // is on "»" or inside the menu, keep the popup open so a row
                    // can be the drop target.
                    let popup_id = egui::Popup::default_response_id(&more);
                    let menu_memory = more.id.with("overflow_drag_menu");
                    let last_menu = ui.ctx().data(|d| d.get_temp::<egui::Rect>(menu_memory));
                    let over_button = pointer.is_some_and(|p| more.rect.contains(p));
                    let over_menu =
                        pointer.is_some_and(|p| last_menu.is_some_and(|rect| rect.contains(p)));
                    let hold_open = drag_from.is_some() && (over_button || over_menu);
                    if hold_open {
                        egui::Popup::open_id(ui.ctx(), popup_id);
                    } else if drag_from.is_some() {
                        egui::Popup::close_id(ui.ctx(), popup_id);
                    }
                    let mut popup = egui::Popup::menu(&more);
                    if hold_open {
                        // `.open(true)` ignores the click-outside close for this frame.
                        popup = popup.open(true);
                    }
                    let _ = popup.show(|ui| {
                        for (offset, (name, tab)) in ordered[shown..].iter().enumerate() {
                            let index = shown + offset;
                            let resp = ui.selectable_label(
                                app.tab == *tab,
                                crate::ui_prefs::tab_label(name),
                            );
                            // A row in the open menu is a drop target at
                            // its index in the full ordered list.
                            if let Some(from) = drag_from {
                                overflow_rows.push((index, resp.rect));
                                if pointer.is_some_and(|p| resp.rect.contains(p))
                                    && let Some(to) = tab_drop_index(
                                        from,
                                        TabDrop::Slot(index),
                                        shown,
                                        ordered.len(),
                                    )
                                {
                                    crate::widgets::tab_drag::drop_hline(ui, resp.rect, from, to);
                                }
                            }
                            if resp.clicked() {
                                app.tab = *tab;
                                ui.close();
                            }
                        }
                        menu_rect = Some(ui.min_rect());
                    });
                    if let Some(rect) = menu_rect {
                        // The union covers the gap between the button and the rows.
                        let union = rect.union(more.rect);
                        ui.ctx().data_mut(|d| d.insert_temp(menu_memory, union));
                    } else {
                        ui.ctx().data_mut(|d| d.remove::<egui::Rect>(menu_memory));
                    }
                    overflow_rect = Some(more.rect);
                    if hidden_selected {
                        let rect = more.rect;
                        ui.painter().line_segment(
                            [
                                egui::pos2(rect.left(), rect.bottom() - 1.5),
                                egui::pos2(rect.right(), rect.bottom() - 1.5),
                            ],
                            egui::Stroke::new(3.0, theme::accent_strong()),
                        );
                    }
                }
                // Drop on a visible tab, on the "»" button (first overflow
                // slot), or on a row of the open "»" menu.
                if let Some(from) = app.shell.tab_order.drag_from {
                    let pointer = crate::widgets::tab_drag::drag_pointer(ui);
                    let on_row = pointer.and_then(|p| {
                        overflow_rows
                            .iter()
                            .find(|(_, rect)| rect.contains(p))
                            .map(|(index, _)| *index)
                    });
                    let on_button =
                        pointer.is_some_and(|p| overflow_rect.is_some_and(|rect| rect.contains(p)));
                    let in_menu =
                        pointer.is_some_and(|p| menu_rect.is_some_and(|rect| rect.contains(p)));
                    // The tab's own rect, not the tool pane under it.
                    let on_visible = if in_menu {
                        None
                    } else {
                        crate::widgets::tab_drag::tab_under(&rects, pointer)
                    };
                    let drop_on = if let Some(index) = on_row {
                        Some(TabDrop::Slot(index))
                    } else if on_button {
                        Some(TabDrop::OverflowButton)
                    } else {
                        on_visible.map(TabDrop::Slot)
                    };
                    let landed = drop_on.and_then(|drop_on| {
                        tab_drop_index(from, drop_on, shown, ordered.len()).map(|to| (drop_on, to))
                    });
                    if let Some((drop_on, to)) = landed {
                        let rect = match drop_on {
                            TabDrop::OverflowButton => overflow_rect,
                            TabDrop::Slot(index) if index < rects.len() => Some(rects[index]),
                            // The menu row draws its own line, on the menu layer.
                            TabDrop::Slot(_) => None,
                        };
                        if let Some(rect) = rect {
                            crate::widgets::tab_drag::drop_line(ui, rect, from, to);
                        }
                    }
                    // A drop on the "»" button can land the tab on its own
                    // slot index, so compare indices here, not in release().
                    let ended = ui.input(|i| i.pointer.any_released());
                    let _ = crate::widgets::tab_drag::release(
                        ui,
                        &mut app.shell.tab_order.drag_from,
                        None,
                    );
                    if ended
                        && let Some((_, to)) = landed
                        && let (Some(&from), Some(&to)) = (full_pos.get(from), full_pos.get(to))
                        && app.shell.tab_order.move_tab(from, to)
                    {
                        app.shell.tab_order.save(&tab_names());
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    ui.add_space(10.0);
                    // The AI pill (Burp AT). WebProbe's assistant view.
                    let pill = egui::Button::new(
                        RichText::new(format!("{}  WebProbe AI", theme::icon::LIGHTNING))
                            .strong()
                            .size(12.5)
                            .color(theme::ink()),
                    )
                    .fill(theme::surface())
                    .stroke(egui::Stroke::new(1.5, c(0xFFB090)))
                    .corner_radius(6.0)
                    .min_size(egui::vec2(112.0, 26.0));
                    let toolbar = crate::ui_prefs::toolbar_shown;
                    if toolbar("WebProbe AI") && ui.add(pill).clicked() {
                        app.tab = Tab::BurpAi;
                    }
                    ui.add_space(8.0);
                    let icon_btn = |ui: &mut Ui, glyph: &str, tip: &str| {
                        let resp = ui.add(
                            egui::Button::new(
                                RichText::new(glyph).size(17.0).color(theme::ink_dim()),
                            )
                            .frame(false)
                            .min_size(egui::vec2(24.0, 24.0)),
                        );
                        // An icon is a private-use glyph: without a name a
                        // screen reader or an automation client is told
                        // nothing (qa/ui-gap-2026-12-22).
                        resp.widget_info(|| {
                            egui::WidgetInfo::labeled(egui::accesskit::Role::Button, true, tip)
                        });
                        resp.on_hover_text(tip).clicked()
                    };
                    if toolbar("Settings") && icon_btn(ui, theme::icon::GEAR, "Settings") {
                        app.shell.settings_open = true;
                    }
                    if toolbar("Search") && icon_btn(ui, theme::icon::MAGNIFYING_GLASS, "Search") {
                        app.search.open = true;
                    }
                    if toolbar("Command palette")
                        && icon_btn(ui, theme::icon::TERMINAL, "Command palette (Ctrl+Shift+K)")
                    {
                        app.shell.palette.open = true;
                    }
                    if toolbar("Browser") && icon_btn(ui, theme::icon::GLOBE, "Open browser") {
                        crate::browser_launch_task::launch_preconfigured_browser(&app.shared);
                    }
                });
            });
            let r = ui.max_rect();
            ui.painter().hline(
                r.x_range(),
                r.bottom() - 0.5,
                egui::Stroke::new(1.0, theme::line()),
            );
        });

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
                            let hms = time_of_day(now);
                            ui.label(
                                RichText::new(format!("{} UTC", &hms[..5]))
                                    .size(12.5)
                                    .color(theme::ink_dim()),
                            );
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

    event_log_window(app, ctx);
    search_window(app, ctx);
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
