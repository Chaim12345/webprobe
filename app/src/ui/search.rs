// The Search tool (Burp's Search window): the term and its options, the
// running search's progress, a results table and the selected hit's
// message. The search is the engine's (`webprobe_core::search`) and runs on
// a worker; no frame waits for it.

use super::*;
use webprobe_core::search::{SearchHit, SearchSource};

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
        hit.excerpt.clone(),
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
    let s = &mut app.search;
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
    let s = &app.search;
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
        None => "Enter a search term and click Go".to_string(),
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
    ui.horizontal_wrapped(|ui| {
        group(ui, "Options");
        ui.checkbox(&mut o.case_sensitive, "Case sensitive");
        ui.checkbox(&mut o.regex, "Regex");
        ui.checkbox(&mut o.negative_match, "Negative match")
            .on_hover_text("List the items that do not contain the search term");
        ui.checkbox(&mut o.in_scope_only, "In-scope only");
    });
    ui.horizontal_wrapped(|ui| {
        group(ui, "Locations");
        ui.checkbox(&mut o.in_request_headers, "Request headers");
        ui.checkbox(&mut o.in_request_body, "Request body");
        ui.checkbox(&mut o.in_response_headers, "Response headers");
        ui.checkbox(&mut o.in_response_body, "Response body");
    });
    ui.horizontal_wrapped(|ui| {
        group(ui, "Tools");
        for source in SearchSource::ALL {
            ui.checkbox(o.tools.slot(source), source.label());
        }
        if ui.small_button("All").clicked() {
            o.tools = webprobe_core::search::SearchTools::all();
        }
        if ui.small_button("None").clicked() {
            o.tools = webprobe_core::search::SearchTools::none();
        }
    });
}

pub(crate) fn search_view(app: &mut App, ui: &mut Ui) {
    // Before anything is drawn: this frame shows what the worker has found.
    app.search.poll();
    ui.heading(RichText::new("Search").color(theme::ink()).size(15.0));
    ui.add_space(4.0);
    let mut go = false;
    ui.horizontal(|ui| {
        let field = ui.add(
            egui::TextEdit::singleline(&mut app.search.query)
                .desired_width((ui.available_width() - 190.0).clamp(160.0, 520.0))
                .hint_text("Search term")
                .font(egui::TextStyle::Monospace),
        );
        go |= field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let running = app.search.is_running();
        go |= ui
            .add_enabled(!running, egui::Button::new("Go"))
            .on_hover_text("Search the chosen tools")
            .clicked();
        if ui
            .add_enabled(running, egui::Button::new("Cancel"))
            .clicked()
        {
            app.search.cancel();
        }
    });
    search_options(app, ui);
    if go && !app.search.is_running() {
        if app.search.query.is_empty() {
            app.search.error = Some("Enter a search term".into());
        } else {
            app.search.start(&app.shared);
        }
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
                egui_extras::StripBuilder::new(ui)
                    .size(egui_extras::Size::remainder())
                    .size(egui_extras::Size::remainder())
                    .horizontal(|mut panes| {
                        panes.cell(|ui| {
                            crate::msgpane::message_pane(
                                ui,
                                "search_req",
                                "Request",
                                req,
                                &mut app.search.req_pane,
                                false,
                                h,
                            )
                        });
                        panes.cell(|ui| {
                            crate::msgpane::message_pane(
                                ui,
                                "search_resp",
                                "Response",
                                e.resp_raw.as_deref(),
                                &mut app.search.resp_pane,
                                true,
                                h,
                            )
                        });
                    });
            });
        });
    // A search in flight: its hits and its progress are drawn as they come.
    if app.search.is_running() {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(100));
    }
}
