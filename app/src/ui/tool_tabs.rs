//! The tool tabs (#2096): a row under the menus, of names, icons or both,
//! or a column at the left of the window. With them come the buttons for
//! the browser, search, settings and the assistant.

use super::{TABS, Tab, tab_names};
use crate::App;
use crate::tab_order::{TabDrop, tab_drop_index};
use crate::theme::{self, c};
use crate::ui_prefs::TabStyle;
use eframe::egui::{self, RichText, Ui};

/// Width the right-hand utilities of the tool bar take (the AI pill, four
/// icon buttons, their gaps and margins), reserved before tabs are laid out.
const UTILITIES_WIDTH: f32 = 290.0;
/// Width of the "»" button that holds the tabs that did not fit.
const OVERFLOW_WIDTH: f32 = 34.0;

/// How many of the tabs, with these widths, fit in `room`. When not all do,
/// the "»" button's width comes out of the room first.
pub(super) fn tabs_that_fit(widths: &[f32], room: f32) -> usize {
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

fn icon(tab: Tab) -> &'static str {
    match tab {
        Tab::Dashboard => theme::icon::GAUGE,
        Tab::Target => theme::icon::CROSSHAIR,
        Tab::Proxy => theme::icon::ARROWS_LEFT_RIGHT,
        Tab::Intruder => theme::icon::ROCKET_LAUNCH,
        Tab::Repeater => theme::icon::REPEAT,
        Tab::Collaborator => theme::icon::BROADCAST,
        Tab::Sequencer => theme::icon::DICE_FIVE,
        Tab::Decoder => theme::icon::BINARY,
        Tab::Comparer => theme::icon::GIT_DIFF,
        Tab::Logger => theme::icon::LIST_BULLETS,
        Tab::Organizer => theme::icon::FOLDER_OPEN,
        Tab::Extensions => theme::icon::PUZZLE_PIECE,
        Tab::Search => theme::icon::LIST_MAGNIFYING_GLASS,
        Tab::Api => theme::icon::BRACKETS_CURLY,
        _ => theme::icon::COMPASS,
    }
}

/// The colour of a tab's text: one that was sent something stands out until
/// it is opened.
fn tab_ink(app: &App, tab: Tab) -> egui::Color32 {
    if app.shell.arrivals.contains(&tab) {
        return theme::accent_strong();
    }
    theme::tab_label_ink(app.tab == tab)
}

/// A tab's text: the user's own name for it, if there is one, and its icon
/// where the style has one.
fn label(style: TabStyle, name: &str, tab: Tab) -> String {
    let name = crate::ui_prefs::tab_label(name);
    match style {
        TabStyle::Text => name,
        _ => format!("{}  {name}", icon(tab)),
    }
}

/// The tabs in the user's order (one is dragged to a new place), without
/// those hidden in Settings > Appearance. The numbers are each shown tab's
/// place in the full order, which is what a drag moves.
fn in_order(app: &App) -> (Vec<usize>, Vec<(&'static str, Tab)>) {
    let order = app.shell.tab_order.indices(TABS.len());
    let full_pos: Vec<usize> = (0..order.len())
        .filter(|k| !crate::ui_prefs::tab_hidden(TABS[order[*k]].0))
        .collect();
    let ordered = full_pos.iter().map(|k| TABS[order[*k]]).collect();
    (full_pos, ordered)
}

/// A button that is only an icon, with the name `tip`.
fn icon_button(ui: &mut Ui, glyph: &str, tip: &str) -> bool {
    icon_response(ui, glyph, tip).clicked()
}

fn icon_response(ui: &mut Ui, glyph: &str, tip: &str) -> egui::Response {
    let resp = ui.add(
        egui::Button::new(RichText::new(glyph).size(17.0).color(theme::ink_dim()))
            .frame(false)
            .min_size(egui::vec2(24.0, 24.0)),
    );
    // An icon is a private-use glyph: without a name a screen reader or an
    // automation client is told nothing (qa/ui-gap-2026-12-22).
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::accesskit::Role::Button, true, tip));
    resp.on_hover_text(tip)
}

fn utility_buttons(app: &mut App, ui: &mut Ui) {
    let toolbar = crate::ui_prefs::toolbar_shown;
    if toolbar("Settings") && icon_button(ui, theme::icon::GEAR, "Settings") {
        app.shell.settings_open = true;
    }
    if toolbar("Search") {
        let button = icon_response(ui, theme::icon::MAGNIFYING_GLASS, "Locator");
        // The way to the Locator when its tab is hidden, so the mark is here.
        if crate::ui_prefs::tab_hidden("Locator") {
            super::news_mark(app, ui, &[Tab::Search], button.rect);
        }
        if button.clicked() {
            app.tab = Tab::Search;
        }
    }
    if toolbar("Command palette")
        && icon_button(ui, theme::icon::TERMINAL, "Command palette (Ctrl+Shift+K)")
    {
        app.shell.palette.open = true;
    }
    if toolbar("Browser") && icon_button(ui, theme::icon::GLOBE, "Open browser") {
        crate::browser_launch_task::launch_preconfigured_browser(&app.shared);
    }
}

/// The right end of the row.
fn utilities(app: &mut App, ui: &mut Ui) {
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
    if crate::ui_prefs::toolbar_shown("WebProbe AI") && ui.add(pill).clicked() {
        app.tab = Tab::BurpAi;
    }
    ui.add_space(8.0);
    utility_buttons(app, ui);
}

/// The tabs in a row under the menus, unless they are in a column.
pub(super) fn row(app: &mut App, ui: &mut Ui) {
    // The tool tab row's look (Settings > Appearance).
    let tabs_style = crate::ui_prefs::with(|p| p.tool_tabs.clone());
    if tabs_style.style == TabStyle::Vertical {
        return;
    }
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
                let (full_pos, ordered) = in_order(app);
                let mut rects = Vec::with_capacity(ordered.len());
                let galleys: Vec<_> = ordered
                    .iter()
                    .map(|(name, tab)| {
                        let (text, size) = match tabs_style.style {
                            TabStyle::Icon => (icon(*tab).to_string(), tabs_style.font_size + 5.0),
                            _ => (label(tabs_style.style, name, *tab), tabs_style.font_size),
                        };
                        ui.painter().layout_no_wrap(
                            text,
                            egui::FontId::proportional(size),
                            tab_ink(app, *tab),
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
                        tab_ink(app, *tab),
                    );
                    let thick = theme::tab_underline();
                    if sel && thick > 0.0 {
                        let y = theme::tab_underline_y(rect, thick);
                        ui.painter().line_segment(
                            [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
                            egui::Stroke::new(thick, theme::accent_strong()),
                        );
                    }
                    super::news_mark(app, ui, &[*tab], rect);
                    if resp.clicked() {
                        app.tab = *tab;
                    }
                    if tabs_style.style == TabStyle::Icon {
                        resp.on_hover_text(crate::ui_prefs::tab_label(name));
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
                                label(tabs_style.style, name, *tab),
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
                    let hidden: Vec<Tab> = ordered[shown..].iter().map(|(_, t)| *t).collect();
                    super::news_mark(app, ui, &hidden, more.rect);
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
                    utilities(app, ui);
                });
            });
            let r = ui.max_rect();
            ui.painter().hline(
                r.x_range(),
                r.bottom() - 0.5,
                egui::Stroke::new(1.0, theme::line()),
            );
        });
}

/// Space left of a name in the column, for the icon.
const ICON_COLUMN: f32 = 40.0;
const NARROWEST_ROW: f32 = 22.0;

/// The tabs in a column at the left, when that is the style.
pub(super) fn column(app: &mut App, ui: &mut Ui) {
    let style = crate::ui_prefs::with(|p| p.tool_tabs.clone());
    if style.style != TabStyle::Vertical {
        return;
    }
    let narrow = style.collapsed;
    let (full_pos, ordered) = in_order(app);
    let names: Vec<_> = ordered
        .iter()
        .map(|(name, tab)| {
            ui.painter().layout_no_wrap(
                crate::ui_prefs::tab_label(name),
                egui::FontId::proportional(style.font_size),
                tab_ink(app, *tab),
            )
        })
        .collect();
    let widest = names.iter().map(|g| g.size().x).fold(0.0, f32::max);
    let width = if narrow {
        ICON_COLUMN
    } else {
        // Room for the row of buttons under the tabs.
        (ICON_COLUMN + widest + style.padding).max(176.0)
    };
    egui::Panel::left("tool_column")
        .resizable(false)
        // Drawn below, in the colour of the other lines.
        .show_separator_line(false)
        .exact_size(width)
        .frame(egui::Frame::default().fill(theme::surface()))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing = egui::Vec2::ZERO;
            let all = ui.max_rect();
            ui.painter().vline(
                all.right() - 0.5,
                all.y_range(),
                egui::Stroke::new(1.0, theme::line()),
            );
            let buttons = if narrow { 6.0 * 26.0 } else { 26.0 } + 12.0;
            let room = (all.height() - buttons).max(0.0);
            // Closer together before anything has to be scrolled.
            let full = (style.font_size * 2.5).round();
            let row_height =
                (room / ordered.len().max(1) as f32).clamp(NARROWEST_ROW.min(full), full);
            let mut rects = Vec::with_capacity(ordered.len());
            egui::ScrollArea::vertical()
                .id_salt("tool_column_tabs")
                .max_height(room)
                .min_scrolled_height(room)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for (index, (name, tab)) in ordered.iter().enumerate() {
                        let selected = app.tab == *tab;
                        let (rect, resp) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width(), row_height),
                            egui::Sense::click_and_drag(),
                        );
                        rects.push(rect);
                        if resp.drag_started() {
                            app.shell.tab_order.drag_from = Some(index);
                        }
                        resp.widget_info(|| {
                            let role = egui::accesskit::Role::Tab;
                            egui::WidgetInfo::selected(role, true, selected, *name)
                        });
                        if resp.hovered() && !selected && style.hover_highlight {
                            ui.painter().rect_filled(rect, 0.0, theme::tab_hover());
                        }
                        let ink = tab_ink(app, *tab);
                        ui.painter().text(
                            egui::pos2(rect.left() + ICON_COLUMN / 2.0, rect.center().y),
                            egui::Align2::CENTER_CENTER,
                            icon(*tab),
                            egui::FontId::proportional(style.font_size + 4.5),
                            ink,
                        );
                        if !narrow {
                            let name = names[index].clone();
                            let at = egui::pos2(
                                rect.left() + ICON_COLUMN,
                                rect.center().y - name.size().y / 2.0,
                            );
                            ui.painter().galley(at, name, ink);
                        }
                        let thick = theme::tab_underline();
                        if selected && thick > 0.0 {
                            let mark = egui::vec2(thick, rect.height());
                            ui.painter().rect_filled(
                                egui::Rect::from_min_size(rect.min, mark),
                                0.0,
                                theme::accent_strong(),
                            );
                        }
                        super::news_mark(app, ui, &[*tab], rect);
                        if resp.clicked() {
                            app.tab = *tab;
                        }
                        if narrow {
                            resp.on_hover_text(crate::ui_prefs::tab_label(name));
                        }
                    }
                    if let Some(from) = app.shell.tab_order.drag_from {
                        let pointer = crate::widgets::tab_drag::drag_pointer(ui)
                            .filter(|p| ui.clip_rect().contains(*p));
                        let to = crate::widgets::tab_drag::tab_under(&rects, pointer)
                            .filter(|to| *to != from);
                        if let Some(to) = to {
                            crate::widgets::tab_drag::drop_hline(ui, rects[to], from, to);
                        }
                        let moved = crate::widgets::tab_drag::release(
                            ui,
                            &mut app.shell.tab_order.drag_from,
                            to,
                        );
                        if let Some((from, to)) = moved
                            && let (Some(&from), Some(&to)) = (full_pos.get(from), full_pos.get(to))
                            && app.shell.tab_order.move_tab(from, to)
                        {
                            app.shell.tab_order.save(&tab_names());
                        }
                    }
                });
            let foot = egui::Rect::from_min_max(
                egui::pos2(
                    all.left() + if narrow { 0.0 } else { 8.0 },
                    all.bottom() - buttons + 6.0,
                ),
                all.right_bottom(),
            );
            let layout = if narrow {
                egui::Layout::top_down(egui::Align::Center)
            } else {
                egui::Layout::left_to_right(egui::Align::Min)
            };
            ui.scope_builder(egui::UiBuilder::new().max_rect(foot).layout(layout), |ui| {
                ui.spacing_mut().item_spacing = egui::vec2(3.0, 2.0);
                let (glyph, tip) = if narrow {
                    (theme::icon::CARET_LINE_RIGHT, "Show the names of the tools")
                } else {
                    (theme::icon::CARET_LINE_LEFT, "Show only the icons")
                };
                if icon_button(ui, glyph, tip) {
                    crate::ui_prefs::update(|p| p.tool_tabs.collapsed = !narrow);
                }
                if crate::ui_prefs::toolbar_shown("WebProbe AI")
                    && icon_button(ui, theme::icon::LIGHTNING, "WebProbe AI")
                {
                    app.tab = Tab::BurpAi;
                }
                utility_buttons(app, ui);
            });
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The settings are the test thread's own; they are put back for the
    /// next test on it.
    struct Style(crate::ui_prefs::UiPrefs);

    impl Style {
        fn with(style: TabStyle, collapsed: bool) -> Self {
            let before = crate::ui_prefs::get();
            let mut prefs = crate::ui_prefs::UiPrefs::default();
            prefs.tool_tabs.style = style;
            prefs.tool_tabs.collapsed = collapsed;
            crate::ui_prefs::set(prefs);
            Style(before)
        }
    }

    impl Drop for Style {
        fn drop(&mut self) {
            crate::ui_prefs::set(self.0.clone());
        }
    }

    type Texts = Vec<(String, egui::Rect)>;

    fn frame(
        app: &mut App,
        ctx: &egui::Context,
        size: egui::Vec2,
        events: Vec<egui::Event>,
    ) -> Texts {
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            events,
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| super::super::show(app, ui));
        let texts = out
            .shapes
            .iter()
            .filter_map(|cs| match &cs.shape {
                egui::epaint::Shape::Text(t) => {
                    Some((t.galley.text().to_string(), t.visual_bounding_rect()))
                }
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        texts
    }

    fn settled(size: egui::Vec2) -> (App, egui::Context, Texts) {
        let mut app = App::new(crate::net::Shared::in_memory());
        let ctx = egui::Context::default();
        let mut texts = Vec::new();
        for _ in 0..3 {
            texts = frame(&mut app, &ctx, size, Vec::new());
        }
        (app, ctx, texts)
    }

    /// Where the text is painted in the column, below the menus.
    fn in_column(texts: &Texts, text: &str) -> Option<egui::Rect> {
        texts
            .iter()
            .find(|(t, r)| t == text && r.min.y > 26.0 && r.max.x < 180.0)
            .map(|(_, r)| *r)
    }

    fn press(at: egui::Pos2, pressed: bool) -> egui::Event {
        egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        }
    }

    #[test]
    fn a_column_shows_every_tool_at_any_window_size() {
        let _style = Style::with(TabStyle::Vertical, false);
        for size in [egui::vec2(1440.0, 900.0), egui::vec2(800.0, 600.0)] {
            let (mut app, ctx, texts) = settled(size);
            let mut last = 0.0;
            for (name, tab) in TABS {
                let name_at = in_column(&texts, name).unwrap_or_else(|| panic!("{name}: {size}"));
                let icon_at = in_column(&texts, icon(tab)).expect("its icon");
                assert!(
                    icon_at.max.x <= name_at.min.x,
                    "{name}: the icon is before it"
                );
                assert!(name_at.min.y > last && name_at.max.y < size.y, "{name}");
                last = name_at.min.y;
            }
            let browser = in_column(&texts, theme::icon::GLOBE).expect("the buttons");
            assert!(browser.min.y > last && browser.max.y <= size.y);
            // There is no row as well, and no menu for what does not fit.
            assert!(!texts.iter().any(|(t, _)| t == "\u{bb}"));

            let at = in_column(&texts, "Decoder").unwrap().center();
            for pressed in [true, false] {
                let events = vec![egui::Event::PointerMoved(at), press(at, pressed)];
                frame(&mut app, &ctx, size, events);
            }
            assert!(app.tab == Tab::Decoder);
        }
    }

    #[test]
    fn a_narrow_column_and_a_row_of_icons_have_no_names() {
        let size = egui::vec2(1440.0, 900.0);
        for (style, collapsed) in [(TabStyle::Vertical, true), (TabStyle::Icon, false)] {
            let _style = Style::with(style, collapsed);
            let (_, _, texts) = settled(size);
            // "Sequencer" is nowhere else in the window.
            assert!(!texts.iter().any(|(t, _)| t == "Sequencer"), "{style:?}");
            for (name, tab) in TABS {
                assert!(texts.iter().any(|(t, _)| t == icon(tab)), "{name}");
            }
        }
        let _style = Style::with(TabStyle::TextAndIcon, false);
        let (_, _, texts) = settled(size);
        let both = label(TabStyle::TextAndIcon, "Sequencer", Tab::Sequencer);
        assert!(texts.iter().any(|(t, _)| *t == both));
    }

    /// A tab dragged down the column lands where it is dropped.
    #[test]
    fn a_tab_is_dragged_to_a_new_place_in_the_column() {
        let _style = Style::with(TabStyle::Vertical, false);
        let size = egui::vec2(1440.0, 900.0);
        let (mut app, ctx, texts) = settled(size);
        let from = in_column(&texts, "Target").unwrap().center();
        let to = in_column(&texts, "Repeater").unwrap().center();
        let moved = |at| egui::Event::PointerMoved(at);
        frame(&mut app, &ctx, size, vec![moved(from), press(from, true)]);
        frame(
            &mut app,
            &ctx,
            size,
            vec![moved(from + egui::vec2(0.0, 12.0))],
        );
        frame(&mut app, &ctx, size, vec![moved(to)]);
        assert_eq!(app.shell.tab_order.drag_from, Some(1));
        frame(&mut app, &ctx, size, vec![press(to, false)]);
        let names: Vec<&str> = in_order(&app).1.iter().map(|(name, _)| *name).collect();
        let first = ["Dashboard", "Proxy", "Intruder", "Repeater", "Target"];
        assert_eq!(names[..5], first);
    }
}
