// The Locator tab: what the items of the project contain. For each of its
// searches the kind, the term and the options, the progress, a results table
// and the selected hit's message. The search is the engine's
// (`webprobe_core::search`) and runs on a worker; no frame waits for it.

use super::*;
use crate::search_view::{MAX_RESULTS, MAX_SEARCHES, one_line, tools_of};
use crate::view_menu::ViewMenu;
pub(crate) use webprobe_core::search::SearchKind;
use webprobe_core::search::{SearchHit, SearchSource};

/// Mark a name, drawn in `rect` with those of `tabs`: the Locator's while a
/// watch has matches nobody has seen (a few flashes, then a dot that stays),
/// and a tool's that was sent something, with the dot.
pub(crate) fn news_mark(app: &App, ui: &Ui, tabs: &[Tab], rect: egui::Rect) {
    let dot = |ui: &Ui| {
        let at = egui::pos2(rect.right() - 6.0, rect.top() + 8.0);
        ui.painter().circle_filled(at, 3.5, theme::accent());
    };
    if tabs.iter().any(|tab| app.shell.arrivals.contains(tab)) {
        dot(ui);
    }
    if !app.search.has_news() || !tabs.contains(&Tab::Search) {
        return;
    }
    let now = ui.input(|i| i.time);
    // Animations are switched off in Settings > Appearance: the mark is enough.
    let still = ui.style().animation_time == 0.0;
    if let Some((lit, next)) = app.search.flash(now).filter(|_| !still) {
        if lit {
            let glow = theme::accent().gamma_multiply(0.35);
            ui.painter().rect_filled(rect, 0.0, glow);
        }
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_secs_f64(next));
    }
    dot(ui);
}

/// Results table columns: label and default width.
pub(crate) const SEARCH_COLUMNS: [(&str, f32); 10] = [
    ("#", 60.0),
    ("Tool", 84.0),
    ("Host", 170.0),
    ("Method", 62.0),
    ("URL", 280.0),
    ("Status", 56.0),
    ("Length", 70.0),
    ("Item", 150.0),
    ("Match", 120.0),
    ("Excerpt", 420.0),
];

const ROW_H: f32 = 19.0;

/// One hit's cells, in `SEARCH_COLUMNS` order.
pub(crate) fn search_cells(hit: &SearchHit) -> [String; 10] {
    [
        hit.id.to_string(),
        hit.source.label().to_string(),
        hit.host.clone(),
        hit.method.clone(),
        hit.url.clone(),
        hit.status.clone(),
        hit.length.to_string(),
        hit.label.clone(),
        hit.location
            .map(|l| l.label().to_string())
            .unwrap_or_default(),
        one_line(&hit.excerpt),
    ]
}

/// Sort key of a hit for a column: numbers sort as numbers.
pub(crate) fn search_sort_key(hit: &SearchHit, col: usize) -> String {
    match col {
        0 => format!("{:020}", hit.id),
        6 => format!("{:020}", hit.length),
        _ => search_cells(hit)
            .into_iter()
            .nth(col)
            .unwrap_or_default()
            .to_lowercase(),
    }
}

/// The table's row order for the current sort. While a search runs the
/// rows stay in the order they arrive: sorting a growing list every frame
/// would cost more than the search.
fn search_order(app: &mut App) {
    let s = &mut *app.search;
    let sort_col = if s.is_running() {
        usize::MAX
    } else {
        s.table.sort_col
    };
    let key = (sort_col, s.table.sort_asc, s.results.len());
    if s.order_key == key && s.order.len() == s.results.len() {
        return;
    }
    s.order = (0..s.results.len()).collect();
    if sort_col != usize::MAX {
        let results = &s.results;
        table::sort_rows(&mut s.order, &s.table, |i, col| {
            search_sort_key(&results[*i], col)
        });
    }
    s.order_key = key;
}

/// The line under the options: progress while the search runs, then how it
/// ended.
pub(crate) fn search_status(app: &App) -> String {
    let s = &*app.search;
    let n = s.results.len();
    let results = if n == 1 {
        "1 result".to_string()
    } else {
        format!("{n} results")
    };
    if let Some(e) = &s.error {
        return e.clone();
    }
    if s.is_running()
        && let Some(percent) = s.reading_file
    {
        return format!("Searching: reading the project file, {percent} %, {results}");
    }
    if s.is_running() {
        return format!(
            "Searching: searched {} of {} items, {results}",
            s.progress.0, s.progress.1
        );
    }
    match s.summary {
        None if s.opts.kind.lists_all() => {
            "Click Go to list them all, or enter a term first".to_string()
        }
        None if s.opts.kind == SearchKind::References => {
            "Enter the address to find references to and click Go".to_string()
        }
        None => "Enter a search term and click Go".to_string(),
        Some(_) if s.watch && s.is_full() => {
            format!("The watch has the {MAX_RESULTS} results it can keep and looks no further")
        }
        Some(_) if s.watch => format!("{results}, watching for new items until WebProbe is closed"),
        Some(sum) if sum.truncated => format!(
            "Stopped at the first {n} results (searched {} of {} items); narrow the search to see the rest",
            sum.searched, s.progress.1
        ),
        Some(sum) if sum.cancelled => format!(
            "Cancelled: searched {} of {} items, {results}",
            sum.searched, s.progress.1
        ),
        Some(sum) => format!("{results} in {} items", sum.searched),
    }
}

/// Run a row-menu command on the hit at `at`: the same commands, through
/// the same code, as the Logger and Organizer row menus.
pub(crate) fn search_command(app: &mut App, at: usize, cmd: &str) {
    let Some(hit) = app.search.results.get(at) else {
        return;
    };
    let tool = hit.source.label();
    let Some(e) = webprobe_core::search::hit_entry(&app.shared, hit) else {
        feedback::toast(
            feedback::Level::Warn,
            "This item has no message to send (it was deleted, or the issue has no evidence)",
        );
        return;
    };
    let cmd = cmd.to_string();
    crate::item_commands::with_messages(app, vec![e], move |app, entry| {
        let [e] = entry else { return };
        if e.req_raw.is_empty() {
            feedback::toast(feedback::Level::Warn, "This item has no request to send");
        } else if cmd == "organizer" {
            send_entry_to_organizer(app, e, tool);
        } else {
            logger_command(app, e, &cmd);
        }
    });
}

fn search_options(app: &mut App, ui: &mut Ui) {
    let o = &mut app.search.opts;
    let group = |ui: &mut Ui, title: &str| {
        ui.label(RichText::new(title).size(12.0).color(theme::ink_faint()));
    };
    let text = o.kind == SearchKind::Text;
    ui.horizontal_wrapped(|ui| {
        group(ui, "Options");
        if o.kind != SearchKind::References {
            ui.checkbox(&mut o.case_sensitive, "Case sensitive");
            ui.checkbox(&mut o.regex, "Regex");
        }
        if text {
            ui.checkbox(&mut o.negative_match, "Negative match")
                .on_hover_text("List the items that do not contain the search term");
        }
        ui.checkbox(&mut o.in_scope_only, "In-scope only");
    });
    if text {
        ui.horizontal_wrapped(|ui| {
            group(ui, "Locations");
            ui.checkbox(&mut o.in_request_headers, "Request headers");
            ui.checkbox(&mut o.in_request_body, "Request body");
            ui.checkbox(&mut o.in_response_headers, "Response headers");
            ui.checkbox(&mut o.in_response_body, "Response body");
        });
    }
    if o.kind == SearchKind::Parameters {
        ui.horizontal_wrapped(|ui| {
            group(ui, "Look in");
            ui.checkbox(&mut o.in_names, "Names");
            ui.checkbox(&mut o.in_values, "Values");
        });
    }
    ui.horizontal_wrapped(|ui| {
        group(ui, "Tools");
        for source in SearchSource::ALL {
            if o.kind.looks_in(source) {
                ui.checkbox(o.tools.slot(source), source.label());
            }
        }
        if ui.small_button("All").clicked() {
            o.tools = tools_of(o.kind);
        }
        if ui.small_button("None").clicked() {
            o.tools = webprobe_core::search::SearchTools::none();
        }
    });
}

/// The searches side by side: one to pick, close or add.
fn search_list(app: &mut App, ui: &mut Ui) {
    let (mut pick, mut close) = (None, None);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        for (at, search) in app.search.searches.iter().enumerate() {
            let mut name = search.title();
            if search.watch {
                name = format!("{}  {name}", theme::icon::EYE);
            }
            if search.fresh > 0 {
                name = format!("{name} ({} new)", search.fresh);
            }
            let mut text = RichText::new(name).size(12.5);
            if search.fresh > 0 {
                text = text.strong();
            }
            if (ui.push_id(search.number, |ui| {
                ui.selectable_label(at == app.search.current, text)
            }))
            .inner
            .clicked()
            {
                pick = Some(at);
            }
            let x = ui.add(egui::Button::new(RichText::new("\u{d7}").size(12.5)).frame(false));
            x.widget_info(|| {
                egui::WidgetInfo::labeled(egui::accesskit::Role::Button, true, "Close search")
            });
            if x.on_hover_text("Close this search").clicked() {
                close = Some(at);
            }
            ui.add_space(6.0);
        }
        let room = app.search.searches.len() < MAX_SEARCHES;
        if ui
            .add_enabled(room, egui::Button::new("+"))
            .on_hover_text("Another search beside this one")
            .on_disabled_hover_text(format!("No more than {MAX_SEARCHES} searches"))
            .clicked()
        {
            app.search.open_blank();
        }
    });
    if let Some(at) = pick {
        app.search.current = at;
    }
    if let Some(at) = close {
        app.search.close(at);
    }
}

pub(crate) fn search_view(app: &mut App, ui: &mut Ui) {
    // Before anything is drawn: this frame shows what the worker has found.
    app.search.poll();
    search_list(app, ui);
    ui.add_space(4.0);
    // What a widget remembers (undo, scrolling) is its own search's.
    let number = app.search.number;
    ui.push_id(number, |ui| one_search(app, ui));
}

fn one_search(app: &mut App, ui: &mut Ui) {
    let mut go = false;
    ui.horizontal(|ui| {
        let kind = &mut app.search.opts.kind;
        egui::ComboBox::from_id_salt("locator_kind")
            .selected_text(kind.label())
            .width(110.0)
            .show_ui(ui, |ui| {
                for each in SearchKind::ALL {
                    ui.selectable_value(kind, each, each.label());
                }
            });
        let hint = match *kind {
            SearchKind::Text => "Search term",
            SearchKind::Comments | SearchKind::Scripts => "Term, or empty for all",
            SearchKind::References => "https://host/path, host or /path",
            SearchKind::Parameters => "Name, value or name=value",
        };
        // Opened with no term yet: what is typed is the term.
        let drawn = egui::Id::unique("locator_drawn");
        let pass = ui.ctx().cumulative_pass_nr();
        let before: Option<u64> = ui.data(|d| d.get_temp(drawn));
        ui.data_mut(|d| d.insert_temp(drawn, pass));
        let opened = before.is_none_or(|before| before + 1 < pass);
        let field = ui.add(
            egui::TextEdit::singleline(&mut app.search.query)
                .desired_width((ui.available_width() - 520.0).clamp(160.0, 520.0))
                .hint_text(hint)
                .font(egui::TextStyle::Monospace),
        );
        if opened && app.search.query.is_empty() {
            field.request_focus();
        }
        go |= field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.label(RichText::new("Where").size(12.0).color(theme::ink_faint()));
        let field = ui.add(
            egui::TextEdit::singleline(&mut app.search.below)
                .desired_width(200.0)
                .hint_text("Whole project")
                .font(egui::TextStyle::Monospace),
        );
        let field = field.on_hover_text(
            "Only items at this address or below it: https://host/path, host or /path",
        );
        go |= field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let running = app.search.is_running();
        go |= ui
            .add_enabled(!running, egui::Button::new("Go"))
            .on_hover_text("Search what is in the items of the chosen tools")
            .clicked();
        if ui
            .add_enabled(running, egui::Button::new("Cancel"))
            .clicked()
        {
            app.search.cancel();
        }
        let mut watch = app.search.watch;
        if ui
            .checkbox(&mut watch, "Watch")
            .on_hover_text(
                "Keep searching new Proxy history items, WebSocket messages and site map items. \
                 The Locator tab flashes when one matches. A watch is not saved with the \
                 project: it ends when WebProbe is closed.",
            )
            .changed()
        {
            app.search.set_watch(watch);
        }
    });
    search_options(app, ui);
    if go && !app.search.is_running() {
        app.search.start(&app.shared);
    }
    ui.add_space(2.0);
    ui.horizontal(|ui| {
        let status = search_status(app);
        let colour = if app.search.error.is_some() {
            theme::bad()
        } else {
            theme::ink_dim()
        };
        if app.search.is_running() {
            let (done, total) = app.search.progress;
            ui.add(
                egui::ProgressBar::new(if total == 0 {
                    0.0
                } else {
                    done as f32 / total as f32
                })
                .desired_width(140.0)
                .desired_height(8.0),
            );
        }
        ui.label(RichText::new(status).size(12.0).color(colour));
        if !app.search.results.is_empty() && ui.small_button("Copy all").clicked() {
            ui.ctx().copy_text(app.search.as_text());
        }
        crate::search_export::button(app, ui);
    });
    ui.add_space(4.0);

    search_order(app);
    let cols = SEARCH_COLUMNS.map(|(name, w)| {
        if name == "Length" {
            table::Column::right(name, w)
        } else {
            table::Column::new(name, w)
        }
    });
    let full = ui.available_height();
    egui_extras::StripBuilder::new(ui)
        .size(egui_extras::Size::relative(0.45))
        .size(egui_extras::Size::remainder())
        .vertical(|mut strip| {
            strip.cell(|ui| {
                let mut st = app.search.table.clone();
                st.empty_message = Some(
                    if app.search.is_running() {
                        "No results yet"
                    } else if app.search.summary.is_some() {
                        "No results"
                    } else {
                        "Results appear here"
                    }
                    .to_string(),
                );
                let mut pick = None;
                let mut command: Option<(usize, &'static str)> = None;
                let mut moved = app.search.sel;
                if table::keyboard_select(
                    ui.ctx(),
                    &app.search.order[..],
                    &mut moved,
                    &mut st,
                    20,
                    |at| *at,
                ) {
                    pick = moved;
                }
                let sel = moved;
                let results = &app.search.results;
                let cell_state = app.search.table.view();
                let h = (ui.available_height() - ROW_H - 12.0).max(40.0);
                table::table_body(
                    ui,
                    "search_rows",
                    &cols,
                    &app.search.order,
                    &mut st,
                    ROW_H,
                    h,
                    &mut |&at: &usize, ui: &mut Ui| {
                        let Some(hit) = results.get(at) else { return };
                        let rr = egui::Rect::from_min_size(
                            ui.cursor().min,
                            egui::vec2(ui.available_width(), ROW_H),
                        );
                        if sel == Some(at) {
                            ui.painter().rect_filled(rr, 0.0, theme::selection_bg());
                        }
                        let row = ui
                            .horizontal(|ui| {
                                table::cells(
                                    ui,
                                    &cols,
                                    &cell_state,
                                    ROW_H,
                                    &search_cells(hit)
                                        .into_iter()
                                        .enumerate()
                                        .map(|(i, text)| (i, text, None))
                                        .collect::<Vec<_>>(),
                                );
                            })
                            .response
                            .interact(egui::Sense::click());
                        if row.clicked() || row.secondary_clicked() {
                            pick = Some(at);
                        }
                        row.context_menu(|ui| {
                            // The Logger's row menu: scope, scan and the
                            // send-to entries, with Burp's labels.
                            for (label, cmd) in LOGGER_MENU {
                                if label.is_empty() {
                                    ui.separator();
                                } else if menu_action(ui, label) {
                                    command = Some((at, *cmd));
                                }
                            }
                            if menu_action(ui, "Copy URL") {
                                ui.ctx().copy_text(hit.url.clone());
                            }
                            ui.separator();
                            crate::table::copy_menu(ui);
                        });
                    },
                );
                app.search.table = st;
                if let Some(at) = pick {
                    app.search.select(&app.shared, at);
                }
                if let Some((at, cmd)) = command {
                    search_command(app, at, cmd);
                }
            });
            strip.cell(|ui| {
                let Some(e) = app.search.sel_entry.clone() else {
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(if app.search.sel.is_some() {
                            "This item has no message to show"
                        } else {
                            "Select a result to see its request and response"
                        })
                        .size(12.0)
                        .color(theme::ink_faint()),
                    );
                    return;
                };
                if !crate::detail_view::at_hand(&app.shared, &e) {
                    ui.spinner();
                    return;
                }
                let h = ui.available_height().max(full * 0.4);
                let req = (!e.req_raw.is_empty()).then_some(&e.req_raw[..]);
                // #1693: stored bodies are known by their place in the store.
                app.search.req_pane.stable = e.req_raw.stored_identity();
                app.search.resp_pane.stable = e.resp_raw.as_ref().and_then(|b| b.stored_identity());
                app.search.resp_pane.for_page(|| Some(page_source(&e)));
                let menu = ViewMenu::new(app, "Search", || e.clone());
                egui_extras::StripBuilder::new(ui)
                    .size(egui_extras::Size::remainder())
                    .size(egui_extras::Size::remainder())
                    .horizontal(|mut panes| {
                        panes.cell(|ui| {
                            crate::view_menu::pane(
                                Some(&menu),
                                ui,
                                "search_req",
                                req,
                                &mut app.search.req_pane,
                                false,
                                h,
                                e.resp_raw.is_some(),
                            )
                        });
                        panes.cell(|ui| {
                            crate::view_menu::pane(
                                Some(&menu),
                                ui,
                                "search_resp",
                                e.resp_raw.as_deref(),
                                &mut app.search.resp_pane,
                                true,
                                h,
                                e.resp_raw.is_some(),
                            )
                        });
                    });
                menu.finish(app, ui.ctx());
            });
        });
    // A search in flight: its hits and its progress are drawn as they come.
    if app.search.is_running() {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(100));
    }
}

#[cfg(test)]
mod mark_tests {
    use super::*;

    fn frame(app: &mut App, ctx: &egui::Context, time: f64) -> egui::FullOutput {
        let raw = egui::RawInput {
            time: Some(time),
            ..Default::default()
        };
        ctx.run_ui(raw, |ui| {
            let rect = egui::Rect::from_min_size(egui::pos2(10.0, 10.0), egui::vec2(60.0, 30.0));
            news_mark(app, ui, &[Tab::Proxy, Tab::Search], rect);
        })
    }

    /// The circles and filled boxes drawn, and the seconds to the next frame
    /// asked for.
    fn drawn(app: &mut App, still: bool, time: f64) -> (usize, usize, f64) {
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = if still { 0.0 } else { 0.1 });
        // A new context asks for more frames of its own accord at first.
        for _ in 0..4 {
            frame(app, &ctx, time).drop_without_applying_deltas();
        }
        let out = frame(app, &ctx, time);
        let count = |circle: bool| {
            let shapes = out.shapes.iter();
            shapes
                .filter(|s| match &s.shape {
                    egui::Shape::Circle(_) => circle,
                    egui::Shape::Rect(_) => !circle,
                    _ => false,
                })
                .count()
        };
        let delay = out.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
        let found = (count(true), count(false), delay.as_secs_f64());
        out.drop_without_applying_deltas();
        found
    }

    /// The magnifier, then the term: no click on the field in between.
    #[test]
    fn a_search_without_a_term_opens_with_the_keyboard_in_its_field() {
        let mut app = crate::App::new(crate::net::Shared::in_memory());
        let ctx = egui::Context::default();
        let mut frame = |events: Vec<egui::Event>, search: bool| {
            let raw = egui::RawInput {
                events,
                ..Default::default()
            };
            ctx.run_ui(raw, |ui| {
                if search {
                    search_view(&mut app, ui);
                }
            })
            .drop_without_applying_deltas();
            app.search.query.clone()
        };
        frame(vec![], false);
        frame(vec![], true);
        let typed = |text: &str| vec![egui::Event::Text(text.into())];
        assert_eq!(frame(typed("key"), true), "key");
        // Back from another tab the term stands, and nothing is typed into it.
        frame(vec![], false);
        frame(vec![], false);
        frame(vec![], true);
        assert_eq!(frame(typed("x"), true), "key");
    }

    #[test]
    fn the_mark_flashes_unless_animations_are_off_and_then_stays_for_nothing() {
        let mut app = App::new(net::Shared::in_memory());
        assert_eq!(drawn(&mut app, false, 5.0).0, 0, "no news");
        app.search.tell(5.0);
        let (mark, lit, next) = drawn(&mut app, false, 5.0);
        assert!(mark == 1 && lit == 1 && next < 1.0, "{mark} {lit} {next}");
        let (mark, lit, next) = drawn(&mut app, true, 5.0);
        assert!(mark == 1 && lit == 0 && next > 1.0, "{mark} {lit} {next}");
        let (mark, lit, next) = drawn(&mut app, false, 60.0);
        assert!(mark == 1 && lit == 0 && next > 1.0, "{mark} {lit} {next}");
    }
}
