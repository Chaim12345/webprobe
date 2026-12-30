// Split from ui.rs (L5, issue #35). Item bodies unchanged; visibility
// promoted to pub(crate) where siblings across the split need access.

use super::*;
use crate::dialog::WindowExt as _;
use crate::view_menu::ViewMenu;

/// The two-sided editor and the exact line diff live in `analysis_ui`; this only
/// supplies the selected history entry for its "selected request/response" buttons.
pub(crate) fn comparer(app: &mut App, ui: &mut Ui) {
    // Burp's Comparer (live 52685): one item list shown twice ("Select item
    // 1" / "Select item 2"), Paste / Load / Remove / Clear on the right, and
    // "Compare ... Words / Bytes" opening a comparison window.
    ui.horizontal(|ui| {
        ui.add_space(4.0);
        ui.label(
            RichText::new("Comparer")
                .strong()
                .size(15.0)
                .color(theme::ink()),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add_space(8.0);
            let _ = ui
                .add(
                    egui::Button::new(RichText::new(theme::icon::QUESTION).size(16.0)).frame(false),
                )
                .on_hover_text("Help: see Discover > Documentation");
        });
    });
    ui.label(RichText::new("This function lets you do a word- or byte-level comparison between different data. You can load, paste, or send data here from other tools and then select the comparison you want to perform.").size(12.5).color(theme::ink_dim()));
    ui.add_space(8.0);
    // The rows show, and sort by, the start of each item: an item can be a
    // response of megabytes, and both tables are drawn on every frame.
    let previews: Vec<String> = app
        .comparer
        .items
        .iter()
        .map(|d| {
            d.chars()
                .take(200)
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect()
        })
        .collect();
    let lens: Vec<usize> = (0..previews.len())
        .map(|i| app.comparer.len_of(i))
        .collect();
    // Two responses of one application often start alike.
    let from: Vec<String> = (app.comparer.items.iter().enumerate())
        .map(|(i, item)| (app.comparer.sent_of(i)).map_or_else(String::new, |s| s.label(item)))
        .collect();
    let cols = [
        table::Column::new("#", 40.0),
        table::Column::new("Length", 70.0),
        table::Column::new("From", 300.0),
        table::Column::new("Data", 900.0),
    ];
    let mut remove = None;
    // #2094: both lists show the items that have this text.
    ui.horizontal(|ui| {
        ui.label(RichText::new("Filter:").size(12.5));
        ui.add(
            egui::TextEdit::singleline(&mut app.comparer.filter)
                .hint_text("Text in the items")
                .desired_width(260.0),
        );
        if !app.comparer.filter.is_empty() {
            if ui.button("Show all").clicked() {
                app.comparer.filter.clear();
            }
            let count = format!("{} of {}", app.comparer.matching().len(), previews.len());
            ui.label(RichText::new(count).size(12.0).color(theme::ink_faint()));
        }
    });
    ui.add_space(6.0);
    let matching = app.comparer.matching();
    let full_h = ui.available_height();
    let btn_w = 96.0;
    egui_extras::StripBuilder::new(ui)
        .size(egui_extras::Size::remainder())
        .size(egui_extras::Size::exact(btn_w + 12.0))
        .horizontal(|mut strip| {
            strip.cell(|ui| {
                for (k, label) in ["Select item 1:", "Select item 2:"].iter().enumerate() {
                    ui.label(RichText::new(*label).size(12.5).color(theme::ink()));
                    let mut st = if k == 0 {
                        app.comparer.table1.clone()
                    } else {
                        app.comparer.table2.clone()
                    };
                    let sel = if k == 0 {
                        app.comparer.sel1
                    } else {
                        app.comparer.sel2
                    };
                    let mut pick = None;
                    let mut rows: Vec<(usize, &str)> = (matching.iter())
                        .filter_map(|i| Some((*i, previews.get(*i)?.as_str())))
                        .collect();
                    // #1703: an empty list says how to fill it.
                    st.empty_message = Some(if previews.is_empty() {
                        "No items yet. Paste or load one, or send it here from another tool (Send to Comparer).".into()
                    } else {
                        "No item has this text.".into()
                    });
                    table::sort_rows(&mut rows, &st, |r, col| match col {
                        0 => format!("{:020}", r.0),
                        1 => format!("{:020}", lens.get(r.0).copied().unwrap_or(0)),
                        2 => from.get(r.0).cloned().unwrap_or_default(),
                        _ => r.1.to_string(),
                    });
                    let h = (full_h / 2.0 - 70.0).max(100.0);
                    ui.allocate_ui(egui::vec2(ui.available_width(), h + 28.0), |ui| {
let view = st.view();
                        table::table_body(
                            ui,
                            if k == 0 { "cmp1" } else { "cmp2" },
                            &cols,
                            &rows,
                            &mut st,
                            19.0,
                            h,
                            &mut |(i, d), ui| {
                                let rr = egui::Rect::from_min_size(
                                    ui.cursor().min,
                                    egui::vec2(ui.available_width(), 19.0),
                                );
                                if sel == Some(*i) {
                                    ui.painter().rect_filled(rr, 0.0, theme::selection_bg());
                                }
                                // The row's click area is registered before its
                                // cells, under an id unique to this table and row,
                                // so a click lands even when press and release come
                                // in one frame (automation) and the two tables'
                                // rows never share an id.
                                let row = ui.interact(
                                    rr,
                                    egui::Id::unique(("comparer-row", k, *i)),
                                    egui::Sense::click(),
                                );
                                ui.horizontal(|ui| {
                                    table::cells(
                                        ui,
                                        &cols,
                                        &view,
                                        19.0,
                                        &[
                                            (0, (i + 1).to_string(), None),
                                            (
                                                1,
                                                lens.get(*i)
                                                    .copied()
                                                    .unwrap_or(d.len())
                                                    .to_string(),
                                                None,
                                            ),
                                            (2, from.get(*i).cloned().unwrap_or_default(), None),
                                            (3, d.to_string(), None),
                                        ],
                                    );
                                });
                                row.context_menu(|ui| {
                                    if ui.button("Remove item").clicked() {
                                        remove = Some(*i);
                                        ui.close();
                                    }
                                    ui.separator();
                                    table::copy_menu(ui);
                                });
if row.clicked() {
                                    pick = Some(*i);
                                }
                            },
                        );
                    });
                    if k == 0 {
                        app.comparer.table1 = st;
                        if pick.is_some() {
                            app.comparer.sel1 = pick;
                        }
                    } else {
                        app.comparer.table2 = st;
                        if pick.is_some() {
                            app.comparer.sel2 = pick;
                        }
                    }
                    ui.add_space(8.0);
                }
            });
            if let Some(i) = remove {
                app.comparer.remove(i);
                // The items after it moved up, the selected ones with them.
                for sel in [&mut app.comparer.sel1, &mut app.comparer.sel2] {
                    *sel = match *sel {
                        Some(at) if at == i => None,
                        Some(at) if at > i => Some(at - 1),
                        at => at,
                    };
                }
            }
            strip.cell(|ui| {
                ui.add_space(26.0);
                let b = |ui: &mut Ui, t: &str| {
                    ui.add_sized([btn_w, 22.0], egui::Button::new(RichText::new(t).strong()))
                        .clicked()
                };
                if b(ui, "Paste") {
                    app.comparer.paste_pending = true;
                    ui.ctx()
                        .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                }
                if b(ui, "Load") {
                    if let Ok(t) = std::fs::read(app.comparer.load_path.trim()) {
                        app.comparer.push_bytes(&t);
                    } else {
                        feedback::toast(
                            feedback::Level::Error,
                            "Could not read the file named below",
                        );
                    }
                }
                // #991: the typed path stays; "Select file..." opens the chooser.
                crate::file_chooser::path_field(
                    ui,
                    "comparer_load",
                    &mut app.comparer.load_path,
                    "file path",
                    btn_w,
                    crate::file_chooser::Mode::Open,
                );
                if b(ui, "Remove")
                    && let Some(i) = app.comparer.sel1.or(app.comparer.sel2)
                {
                    app.comparer.remove(i);
                    app.comparer.sel1 = None;
                    app.comparer.sel2 = None;
                }
                let clear_id = egui::Id::unique("confirm_clear_comparer");
                if b(ui, "Clear") {
                    crate::confirm::open(ui.ctx(), clear_id);
                }
                let n = app.comparer.items.len();
                if crate::confirm::show(ui.ctx(), clear_id, || {
                    crate::confirm::Confirm::remove("Clear Comparer", n, "item", "items")
                }) {
                    app.comparer.clear();
                    app.comparer.sel1 = None;
                    app.comparer.sel2 = None;
                }
                ui.add_space((ui.available_height() - 134.0).max(10.0));
                ui.label(RichText::new("Compare ...").size(12.5).color(theme::ink()));
                let ready = app.comparer.sel1.is_some() && app.comparer.sel2.is_some();
                let comparing = app.comparer.is_comparing();
                for label in ["Words", "Bytes", "Characters"] {
                    if ui
                        .add_enabled(
                            ready && !comparing,
                            egui::Button::new(RichText::new(label).strong())
                                .min_size(egui::vec2(btn_w, 22.0)),
                        )
                        .clicked()
                        && let (Some(a), Some(b)) = (app.comparer.sel1, app.comparer.sel2)
                    {
                        app.comparer.compare(ui.ctx(), a, b, label);
                    }
                }
                let pair = (app.comparer.sel1).zip(app.comparer.sel2).and_then(|(a, b)| {
                    let sent = |i| app.comparer.sent_of(i).cloned();
                    Some(((a, b), sent(a)?, sent(b)?))
                });
                let masked = ui
                    .add_enabled(
                        pair.is_some() && !comparing,
                        egui::Button::new(RichText::new("Masked...").strong())
                            .min_size(egui::vec2(btn_w, 22.0)),
                    )
                    .on_hover_text("Send the two requests several times, and grey out what varies between the answers. Asks first.")
                    .on_disabled_hover_text("Needs two items that another tool sent here, whose requests can be sent again");
                if masked.clicked()
                    && let Some((items, first, second)) = pair
                {
                    app.comparer.masked.ask(items, first, second);
                }
                if comparing {
                    ui.spinner();
                }
            });
        });
    if app.comparer.paste_pending {
        let pasted: Option<String> = ui.input(|i| {
            i.events.iter().find_map(|e| {
                if let egui::Event::Paste(t) = e {
                    Some(t.clone())
                } else {
                    None
                }
            })
        });
        if let Some(t) = pasted {
            app.comparer.items.push(t);
            app.comparer.paste_pending = false;
        }
    }
    crate::masked_compare::window(app, ui.ctx());
    app.comparer.compare_reopened(ui.ctx());
    app.comparer.take_compared();
    if let Some((a, b, bytes)) = app.comparer.window {
        let mut open = true;
        let Some(result) = app.comparer.result.clone() else {
            if !app.comparer.is_comparing() {
                app.comparer.window = None;
            }
            return;
        };
        let unit_name = match app.comparer.unit_label {
            _ if app.comparer.is_masked() => "Masked",
            "Bytes" => "Byte",
            "Characters" => "Character",
            _ => "Word",
        };
        let title = format!(
            "{unit_name} compare of #{} and #{} ({} {})",
            a + 1,
            b + 1,
            result.differences,
            if result.differences == 1 {
                "difference"
            } else {
                "differences"
            }
        );
        // A comparison's result, kept open beside the work: a floating
        // panel.
        crate::dialog::panel(title.clone())
            .default_pos(crate::theme::window_pos(ui.ctx()))
            .default_size(egui::vec2(1000.0, 620.0))
            .show_panel(ui.ctx(), &mut open, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Key:").size(12.5));
                    for (name, col) in [
                        ("Modified", 0x9FBBD4),
                        ("Deleted", 0xEE95A1),
                        ("Added", 0x9BCF88),
                    ] {
                        egui::Frame::NONE
                            .fill(c(col))
                            .inner_margin(egui::Margin::symmetric(6, 1))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(name).size(12.0).color(egui::Color32::BLACK),
                                );
                            });
                    }
                    if app.comparer.is_masked() {
                        ui.label(RichText::new("Varies").size(12.0).color(theme::ink_faint()));
                    }
                    if result.capped {
                        ui.label(
                            RichText::new("(very different: the middle is shown as one block)")
                                .size(12.0)
                                .color(theme::ink_faint()),
                        );
                    }
                    // Burp's result window: Text | Hex view and Sync views.
                    ui.add_space(16.0);
                    let mut view = (app.comparer.by_meaning, app.comparer.hex);
                    ui.radio_value(&mut view, (false, false), "Text");
                    ui.radio_value(&mut view, (false, true), "Hex");
                    let hex = view.1;
                    ui.radio_value(&mut view, (true, hex), "Semantic")
                        .on_hover_text("What differs in the method, path, status, headers, cookies and parameters");
                    (app.comparer.by_meaning, app.comparer.hex) = view;
                    ui.add_space(8.0);
                    ui.add_enabled_ui(!app.comparer.by_meaning, |ui| {
                        ui.checkbox(&mut app.comparer.inline, "Inline")
                            .on_hover_text("Both items in one text: what only the first has, then what only the second has");
                        let sides = !app.comparer.inline;
                        ui.add_enabled(
                            sides,
                            egui::Checkbox::new(&mut app.comparer.sync, "Sync views"),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .button("Export")
                            .on_hover_text(
                                "Write both sides with the differences highlighted as an HTML page",
                            )
                            .clicked()
                        {
                            let path = app.comparer.export_path.trim().to_string();
                            if crate::export_guard::may_write(ui.ctx(), "comparer", &path) {
                                match std::fs::write(
                                    &path,
                                    crate::compare::export_html(&result, &title),
                                ) {
                                    Ok(()) => feedback::toast(
                                        feedback::Level::Success,
                                        format!("Comparison written to {path}"),
                                    ),
                                    Err(e) => feedback::toast(
                                        feedback::Level::Error,
                                        format!("Could not write {path}: {e}"),
                                    ),
                                }
                            }
                        }
                        crate::file_chooser::path_field(
                            ui,
                            "comparer_export",
                            &mut app.comparer.export_path,
                            "diff.html",
                            250.0,
                            crate::file_chooser::Mode::Save,
                        );
                    });
                });
                ui.add_space(6.0);
                if app.comparer.by_meaning {
                    semantic_table(ui, (a, b), app.comparer.semantic.as_ref());
                    return;
                }
                let sides: &[usize] = if app.comparer.inline {
                    &[crate::compare_view::INLINE]
                } else {
                    &[0, 1]
                };
                let hex = app.comparer.hex;
                let sync = app.comparer.sync && !app.comparer.inline;
                let mut scroll = app.comparer.scroll;
                let mut cursor = app.comparer.diff_cursor;
                let pending = app.comparer.diff_pending;
                let mut new_pending: [Option<f32>; 3] = [None; 3];
                ui.columns(sides.len(), |cols2| {
                    for (&side, col) in sides.iter().zip(cols2) {
                        // Byte compares show unprintable bytes as dots so the
                        // highlighted runs keep their position.
                        let look = crate::compare_view::Look {
                            hex,
                            dots: bytes,
                            font_size: 12.5,
                        };
                        let drawn = app.comparer.drawn.side(side, &result, look);
                        let (len, starts) = (drawn.len, &drawn.starts);
                        let item = [a, b].get(side).copied();
                        if let Some(i) = item
                            && let Some(sent) = app.comparer.sent_of(i)
                            && let Some(text) = app.comparer.items.get(i)
                        {
                            let from = RichText::new(sent.label(text)).size(12.5);
                            col.add(egui::Label::new(from.color(theme::ink())).truncate());
                        }
                        // Burp's previous/next difference arrows for each pane.
                        let mut moved = false;
                        col.horizontal(|ui| {
                            ui.label(
                                RichText::new(match side {
                                    0 => format!("#{}  Length: {len}", a + 1),
                                    1 => format!("#{}  Length: {len}", b + 1),
                                    _ => format!("#{} and #{}", a + 1, b + 1),
                                })
                                .size(12.5)
                                .color(theme::ink_dim()),
                            );
                            let cur = cursor[side];
                            let last = starts.len().checked_sub(1);
                            if ui
                                .add_enabled(
                                    cur.is_some_and(|k| k > 0),
                                    egui::Button::new(theme::icon::CARET_LEFT).small(),
                                )
                                .on_hover_text("Previous difference")
                                .clicked()
                            {
                                cursor[side] = cur.map(|k| k - 1);
                                moved = true;
                            }
                            if ui
                                .add_enabled(
                                    last.is_some_and(|l| cur.is_none_or(|k| k < l)),
                                    egui::Button::new(theme::icon::CARET_RIGHT).small(),
                                )
                                .on_hover_text("Next difference")
                                .clicked()
                            {
                                cursor[side] = Some(cur.map_or(0, |k| k + 1));
                                moved = true;
                            }
                        });
                        let mut area = egui::ScrollArea::both()
                            .id_salt(("cmpw", side))
                            .auto_shrink([false, false]);
                        if sync {
                            area = area
                                .vertical_scroll_offset(scroll.y)
                                .horizontal_scroll_offset(scroll.x);
                        }
                        if let Some(y) = pending[side] {
                            area = area.vertical_scroll_offset(y);
                            if sync {
                                scroll.y = y;
                            }
                        }
                        let shown_area = area.show(col, |ui| {
                            let width = if hex {
                                f32::INFINITY
                            } else {
                                ui.available_width()
                            };
                            let galley = drawn.laid_out(ui, width, cursor[side]);
                            let target = cursor[side]
                                .filter(|_| moved)
                                .and_then(|k| starts.get(k))
                                .map(|&at| {
                                    galley.pos_from_cursor(egui::text::CCursor::new(at)).min.y
                                });
                            ui.label(galley);
                            target
                        });
                        // Bring the difference into view, a third of the way down.
                        if let Some(y) = shown_area.inner {
                            new_pending[side] =
                                Some((y - shown_area.inner_rect.height() / 3.0).max(0.0));
                        }
                        // With Sync views, whichever side moved leads both.
                        if sync && shown_area.state.unclamped_offset() != scroll {
                            scroll = shown_area.state.unclamped_offset();
                        }
                    }
                });
                app.comparer.scroll = scroll;
                app.comparer.diff_cursor = cursor;
                app.comparer.diff_pending = new_pending;
                if new_pending.iter().any(Option::is_some) {
                    ui.ctx().request_repaint();
                }
            });
        if !open {
            app.comparer.window = None;
        }
    }
}

/// The Comparer's Semantic view (#2094): what two messages say differently.
fn semantic_table(
    ui: &mut Ui,
    (a, b): (usize, usize),
    found: Option<&crate::tool_state::Semantic>,
) {
    let rows = match found {
        Some(Ok(rows)) if rows.is_empty() => {
            ui.label(
                "They say the same: method, path, status, headers, cookies, parameters and body.",
            );
            return;
        }
        Some(Ok(rows)) => rows,
        Some(Err(why)) => {
            ui.label(*why);
            return;
        }
        None => return,
    };
    egui::ScrollArea::both()
        .id_salt("cmp_semantic")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Grid::new("cmp_semantic_rows")
                .num_columns(4)
                .striped(true)
                .spacing([16.0, 6.0])
                .show(ui, |ui| {
                    for title in ["", "Name", &format!("#{}", a + 1), &format!("#{}", b + 1)] {
                        ui.label(RichText::new(title).strong().size(12.5));
                    }
                    ui.end_row();
                    let width = ((ui.available_width() - 260.0) / 2.0).max(160.0);
                    for row in rows {
                        ui.label(RichText::new(row.part).size(12.5).color(theme::ink_dim()));
                        ui.label(RichText::new(&row.name).size(12.5));
                        for value in [&row.left, &row.right] {
                            let text = match value {
                                Some(value) => RichText::new(value).monospace().size(12.5),
                                None => RichText::new("not there")
                                    .italics()
                                    .size(12.5)
                                    .color(theme::ink_faint()),
                            };
                            ui.scope(|ui| {
                                ui.set_max_width(width);
                                ui.add(egui::Label::new(text).wrap());
                            });
                        }
                        ui.end_row();
                    }
                });
        });
}

/// Burp's AI tab slot (build 52685 `burp.Zg4s.ZF` case 7, "Burp AI"). Burp's
/// assistant runs on PortSwigger's cloud; WebProbe AI chats with a
/// user-configured OpenAI-compatible endpoint (ai.rs). Verified against a live
/// model by `ai::tests::live_model_explains_an_exchange`.
pub(crate) fn burp_ai(app: &mut App, ui: &mut Ui) {
    // WebProbe AI: Burp's AI assistant slot, backed by an OpenAI-compatible
    // chat endpoint you configure (nothing is sent until one is set).
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!("{}  WebProbe AI", theme::icon::LIGHTNING))
                .strong()
                .size(15.0)
                .color(theme::ink()),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("New chat").clicked() {
                app.ai.messages.lock().clear();
            }
        });
    });
    ui.add_space(4.0);
    egui::CollapsingHeader::new(RichText::new("Model endpoint").size(12.5))
        .default_open(!app.ai.configured())
        .show(ui, |ui| {
            egui::Grid::new("ai_cfg").num_columns(2).show(ui, |ui| {
                ui.label("Endpoint (OpenAI-compatible):");
                ui.add(egui::TextEdit::singleline(&mut app.ai.endpoint).hint_text("http://127.0.0.1:8080").desired_width(360.0));
                ui.end_row();
                ui.label("Model:");
                ui.add(egui::TextEdit::singleline(&mut app.ai.model).desired_width(360.0));
                ui.end_row();
                ui.label("API key:");
                ui.add(egui::TextEdit::singleline(&mut app.ai.api_key).password(true).desired_width(360.0));
                ui.end_row();
            });
            hint(ui, "Requests and responses you send to WebProbe AI are transmitted to this endpoint. Use a local model server to keep traffic on your machine.");
        });
    ui.add_space(6.0);
    let msgs = app.ai.messages.lock().clone();
    let busy = app.ai.busy.load(Ordering::SeqCst);
    let h = (ui.available_height() - 90.0).max(120.0);
    egui::ScrollArea::vertical().id_salt("ai_chat").max_height(h).auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
        if msgs.is_empty() {
            ui.add_space(30.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("Ask about a request, or right-click any history item and choose Send to WebProbe AI.").size(12.5).color(theme::ink_dim()));
            });
        }
        for m in &msgs {
            let mine = m.role == "user";
            egui::Frame::NONE
                .fill(if mine { c(0xEBF1F6) } else { theme::chrome() })
                .corner_radius(6.0)
                .inner_margin(egui::Margin::same(8))
                .outer_margin(egui::Margin::symmetric(4, 3))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(if mine { "You" } else { "WebProbe AI" }).strong().size(12.0).color(theme::ink()));
                    ui.add(egui::Label::new(RichText::new(&m.text).size(12.5).color(theme::ink_dim())).wrap());
                });
        }
        if busy {
            ui.label(RichText::new("Thinking...").italics().size(12.5).color(theme::ink_hint()));
        }
    });
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        let w = (ui.available_width() - 90.0).max(200.0);
        let r = ui.add(
            egui::TextEdit::multiline(&mut app.ai.input)
                .desired_rows(3)
                .desired_width(w)
                .hint_text("Ask WebProbe AI"),
        );
        let enter =
            r.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter) && i.modifiers.ctrl);
        let can = app.ai.configured() && !busy;
        if ui
            .add_enabled(
                can,
                egui::Button::new(RichText::new("Send").strong().color(egui::Color32::WHITE))
                    .fill(theme::accent_strong())
                    .min_size(egui::vec2(70.0, 26.0)),
            )
            .on_disabled_hover_text("Set the model endpoint first")
            .clicked()
            || (enter && can)
        {
            let text = std::mem::take(&mut app.ai.input);
            app.ai.send(app.shared.clone(), text);
        }
    });
}

/// Organizer item menu, send-to entries (#933 slice 1): Burp's labels and
/// order, the same commands as the Logger and Proxy history menus.
pub(crate) const ORGANIZER_SEND_TO: &[(&str, &str)] = &[
    ("Send to Intruder\tCtrl+I", "intruder"),
    ("Send to Repeater\tCtrl+R", "repeater"),
    ("Send to Sequencer", "sequencer"),
    ("Send to Organizer\tCtrl+O", "organizer"),
    ("Send to Comparer (request)", "cmp_req"),
    ("Send to Comparer (response)", "cmp_resp"),
];

/// An Organizer item as a history entry, so the send-to commands of the
/// other tools apply to it unchanged. The service is the one stored with
/// the item (or its Host header, for older items).
pub(crate) fn organizer_entry(item: &crate::organizer::OrganizerItem) -> net::HistEntry {
    let (host, port, https) = item.http_service();
    let mut first = item.request.lines().next().unwrap_or_default().split(' ');
    let method = first.next().unwrap_or_default().to_string();
    let path = first.next().unwrap_or_default().to_string();
    let status = item
        .response
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .unwrap_or_default()
        .to_string();
    net::HistEntry {
        id: item.id,
        ts: item.created,
        method,
        host,
        port,
        https,
        path,
        status,
        resp_len: item.response_bytes().len(),
        req_raw: item.request_bytes().to_vec().into(),
        resp_raw: (!item.response.is_empty()).then(|| item.response_bytes().to_vec().into()),
        ..Default::default()
    }
}

/// Organizer item menu, slice 4 of #933: scan the item's message, as the
/// Proxy history menu does.
pub(crate) const ORGANIZER_SCAN: &[(&str, &str)] = &[
    ("Passive scan selected message", "passive"),
    ("Active scan selected message", "scan"),
];

/// Organizer item menu, slice 5 of #933: the item in WebProbe's browser.
/// The response entry needs a response.
pub(crate) const ORGANIZER_BROWSER: &[(&str, &str)] =
    &[("Open response in browser", "show_browser")];

/// Burp's "Request in browser" submenu: with the cookies the item was sent
/// with, or with the browser's own.
pub(crate) const ORGANIZER_REQUEST_IN_BROWSER: &[(&str, &str)] = &[
    ("In original session", "req_browser_original"),
    ("In current session", "req_browser"),
];

/// The browser URL for an Organizer item command (`show_browser` or
/// `req_browser`): the proxy answers it from the stored item.
pub(crate) fn organizer_browser_url(
    shared: &net::Shared,
    id: u64,
    cmd: &str,
) -> Option<(String, String)> {
    match cmd {
        "show_browser" => Some((
            "Show response in browser".into(),
            net::browser_link(shared, &format!("/show/organizer/{id}")),
        )),
        "req_browser" => Some((
            "Request in browser".into(),
            net::browser_link(shared, &format!("/repeat/organizer/{id}")),
        )),
        "req_browser_original" => Some((
            "Request in browser (original session)".into(),
            net::browser_link(shared, &format!("/repeat/organizer/{id}?session=original")),
        )),
        _ => None,
    }
}

/// Organizer item menu, slice 2 of #933: Burp's copy and notes entries
/// (Export as CSV is a submenu with its file field).
pub(crate) const ORGANIZER_ITEM_ACTIONS: &[(&str, &str)] = &[
    // Slice 3.
    ("Add to scope", "scope"),
    ("Delete item", "delete"),
    // Slice 2.
    ("Copy URL", "copy_url"),
    ("Copy as curl command (bash)", "copy_curl"),
    ("Add notes", "notes"),
];

/// What Copy URL / Copy as curl command (bash) put on the clipboard for an
/// item: the same text as the Proxy history entries.
pub(crate) fn organizer_copy_text(
    item: &crate::organizer::OrganizerItem,
    cmd: &str,
) -> Option<String> {
    let e = organizer_entry(item);
    match cmd {
        "copy_url" => Some(history_url(&e)),
        "copy_curl" => Some(curl_command_of(&e)),
        _ => None,
    }
}

/// Export one item as CSV: the Organizer export's columns, one row.
pub(crate) fn export_organizer_item(
    item: &crate::organizer::OrganizerItem,
    path: &str,
) -> std::io::Result<()> {
    std::fs::write(path.trim(), crate::organizer::to_csv(&[item], history_time))
}

/// Id of the "focus the Notes field" request that Add notes leaves.
pub(crate) fn org_notes_focus_id() -> egui::Id {
    egui::Id::unique("organizer_focus_notes")
}

/// One Organizer item menu command: copy, export, notes, or a send-to.
pub(crate) fn organizer_item_action(app: &mut App, ctx: &egui::Context, id: u64, cmd: &str) {
    let Some(item) = app.shared.organizer().lock().get(id).cloned() else {
        return;
    };
    match cmd {
        "copy_url" | "copy_curl" => {
            if let Some(text) = organizer_copy_text(&item, cmd) {
                ctx.copy_text(text);
            }
        }
        "delete" => {
            crate::undo::delete_organizer_items(app, &[id]);
        }
        "show_browser" | "req_browser" | "req_browser_original" => {
            app.hist.browser_url = organizer_browser_url(&app.shared, id, cmd)
        }
        "notes" => {
            app.org.sel = Some(id);
            ctx.data_mut(|d| d.insert_temp(org_notes_focus_id(), true));
        }
        "export_csv" => {
            let path: String = ctx
                .data_mut(|d| d.get_temp(egui::Id::unique("organizer_item_export_path")))
                .unwrap_or_else(|| crate::save_dir::default_path("webprobe-organizer-item.csv"));
            match export_organizer_item(&item, &path) {
                Ok(()) => {
                    crate::save_dir::remember(path.trim());
                    feedback::toast(
                        feedback::Level::Success,
                        format!(
                            "Exported the item to {}",
                            crate::save_dir::full_path(path.trim())
                        ),
                    );
                }
                Err(e) => feedback::toast(feedback::Level::Error, format!("Export failed: {e}")),
            }
        }
        _ => organizer_command(app, id, cmd),
    }
}

/// An Organizer item menu command on several items, in the table's order.
/// What is about one item alone is done for `clicked`.
pub(crate) fn organizer_items_action(
    app: &mut App,
    ctx: &egui::Context,
    ids: &[u64],
    clicked: u64,
    cmd: &'static str,
) {
    let one = ids.len() < 2
        || matches!(
            cmd,
            "notes" | "export_csv" | "show_browser" | "req_browser" | "req_browser_original"
        );
    if one {
        return organizer_item_action(app, ctx, clicked, cmd);
    }
    let items: Vec<_> = {
        let organizer = app.shared.organizer();
        let organizer = organizer.lock();
        (ids.iter())
            .filter_map(|id| organizer.get(*id).cloned())
            .collect()
    };
    match cmd {
        "copy_url" | "copy_curl" => {
            let all: Vec<String> = (items.iter())
                .filter_map(|item| organizer_copy_text(item, cmd))
                .collect();
            ctx.copy_text(all.join("\n"));
        }
        "delete" => crate::undo::delete_organizer_items(app, ids),
        "organizer" => {
            for id in ids {
                organizer_command(app, *id, cmd);
            }
        }
        _ => logger_rows_command(app, items.iter().map(organizer_entry).collect(), cmd),
    }
}

/// Run one Organizer send-to command on item `id`.
pub(crate) fn organizer_command(app: &mut App, id: u64, cmd: &str) {
    let Some(item) = app.shared.organizer().lock().get(id).cloned() else {
        return;
    };
    let e = organizer_entry(&item);
    if cmd == "organizer" {
        send_entry_to_organizer(app, &e, "Organizer");
    } else {
        logger_command(app, &e, cmd);
    }
}

/// Logger right-click menu: label and command; an empty label is a separator.
pub(crate) const LOGGER_MENU: &[(&str, &str)] = &[
    ("Add to scope", "scope"),
    ("Scan", "scan"),
    ("Passive scan selected message", "passive"),
    ("", ""),
    ("Send to Intruder\tCtrl+I", "intruder"),
    ("Send to Repeater\tCtrl+R", "repeater"),
    ("Send to Sequencer", "sequencer"),
    ("Send to Organizer\tCtrl+O", "organizer"),
    ("Send to Comparer (request)", "cmp_req"),
    ("Send to Comparer (response)", "cmp_resp"),
    ("Send to Decoder", "decoder"),
    ("", ""),
];

/// A Logger menu command on several rows, in the table's order.
pub(crate) fn logger_rows_command(app: &mut App, entries: Vec<net::HistEntry>, cmd: &'static str) {
    match cmd {
        "scope" | "scan" | "passive" | "cmp_req" | "cmp_resp" => {
            history::bulk_history_command(app, &entries, cmd);
        }
        _ => {
            for e in &entries {
                logger_command(app, e, cmd);
            }
        }
    }
}

/// The Logger's own columns, in Burp's order.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LoggerColumn {
    Id,
    Time,
    Tool,
    Method,
    Protocol,
    Host,
    Port,
    Url,
    Ip,
    Path,
    Query,
    Params,
    Status,
    Length,
    Mime,
    Extension,
    Start,
    End,
    Connection,
    Notes,
}

/// Each with its name, its width, and whether it shows at first. The user's
/// regex columns and the Bambda column come after them.
const LOGGER: [(LoggerColumn, &str, f32, bool); 20] = [
    (LoggerColumn::Id, "#", 50.0, true),
    (LoggerColumn::Time, "Time", 150.0, true),
    (LoggerColumn::Tool, "Tool", 70.0, true),
    (LoggerColumn::Method, "Method", 60.0, true),
    (LoggerColumn::Protocol, "Protocol", 60.0, false),
    (LoggerColumn::Host, "Host", 170.0, true),
    (LoggerColumn::Port, "Port", 50.0, false),
    (LoggerColumn::Url, "URL", 260.0, false),
    (LoggerColumn::Ip, "IP", 110.0, false),
    (LoggerColumn::Path, "Path", 200.0, true),
    (LoggerColumn::Query, "Query", 120.0, true),
    (LoggerColumn::Params, "Param count", 80.0, true),
    (LoggerColumn::Status, "Status code", 80.0, true),
    (LoggerColumn::Length, "Length", 70.0, true),
    (LoggerColumn::Mime, "MIME type", 90.0, true),
    (LoggerColumn::Extension, "Extension", 66.0, false),
    (LoggerColumn::Start, "Start response timer", 130.0, true),
    (LoggerColumn::End, "End response timer", 130.0, false),
    (LoggerColumn::Connection, "Connection ID", 90.0, false),
    // Last: `logger_view` writes a team's note into the last of these.
    (LoggerColumn::Notes, "Notes", 160.0, true),
];

const LOGGER_COLUMNS: usize = LOGGER.len();

fn logger_columns() -> [table::Column; LOGGER_COLUMNS] {
    LOGGER.map(|(_, label, width, _)| table::Column::new(label, width))
}

/// Milliseconds from the request to the first byte of its response.
fn logger_start_ms(e: &crate::logger::LogEntry) -> Option<u64> {
    e.timing?.start_ms()
}

/// Milliseconds from the request to the end of its response.
fn logger_end_ms(e: &crate::logger::LogEntry) -> Option<u64> {
    e.timing?.end_ms()
}

/// What the Logger shows of `e` in column `col` of [`LOGGER`].
fn logger_cell(e: &crate::logger::LogEntry, col: usize) -> String {
    let (path, query) = (e.path.split_once('?')).unwrap_or((&e.path, ""));
    match LOGGER[col].0 {
        LoggerColumn::Id => e.id.to_string(),
        LoggerColumn::Time => crate::timefmt::display_time(e.ts),
        LoggerColumn::Tool => e.tool.clone(),
        LoggerColumn::Method => e.method.clone(),
        LoggerColumn::Protocol => if e.https { "https" } else { "http" }.to_string(),
        LoggerColumn::Host => e.host.clone(),
        LoggerColumn::Port => e.port.to_string(),
        LoggerColumn::Url => crate::render_tab::url_of(e.https, &e.host, e.port, &e.path),
        LoggerColumn::Ip => e.address(),
        LoggerColumn::Path => path.to_string(),
        LoggerColumn::Query => query.to_string(),
        LoggerColumn::Params => e.param_count.map_or_else(String::new, |n| n.to_string()),
        LoggerColumn::Status => e.status.clone(),
        LoggerColumn::Length => e.resp_len.to_string(),
        LoggerColumn::Mime => logger_mime_label(&e.mime),
        LoggerColumn::Extension => webprobe_core::intercept_rules::extension_of(&e.path),
        LoggerColumn::Start => logger_start_ms(e).map_or_else(String::new, |ms| ms.to_string()),
        LoggerColumn::End => logger_end_ms(e).map_or_else(String::new, |ms| ms.to_string()),
        LoggerColumn::Connection => e.connection().map_or_else(String::new, |n| n.to_string()),
        LoggerColumn::Notes => e.note.clone(),
    }
}

/// The text a row is sorted by in one of the Logger's own columns: numbers by
/// their value, and rows without a number before those with one.
fn logger_sort_text(e: &crate::logger::LogEntry, col: usize) -> String {
    let number = |n: Option<u64>| n.map_or_else(String::new, |n| format!("{n:020}"));
    match LOGGER[col].0 {
        LoggerColumn::Id => number(Some(e.id)),
        LoggerColumn::Time => number(Some(e.ts)),
        LoggerColumn::Port => number(Some(e.port.into())),
        LoggerColumn::Length => number(Some(e.resp_len as u64)),
        LoggerColumn::Params => number(e.param_count.map(u64::from)),
        LoggerColumn::Start => number(logger_start_ms(e)),
        LoggerColumn::End => number(logger_end_ms(e)),
        LoggerColumn::Connection => number(e.connection().map(u64::from)),
        _ => logger_cell(e, col),
    }
}

/// [`table::merge_sorted_rows`] for ids of log rows, where `fresh` may be
/// older than rows in `old`: a worker answers for them when it has read their
/// messages. Rows with an equal key stand newest first, as sorting all of
/// them gives.
pub(super) fn merge_log_rows(
    old: Vec<u64>,
    mut fresh: Vec<u64>,
    state: &table::TableState,
    key: impl Fn(&u64, usize) -> String,
) -> Vec<u64> {
    use std::cmp::Ordering;
    fresh.sort_unstable_by(|a, b| b.cmp(a));
    fresh.dedup();
    table::sort_rows(&mut fresh, state, &key);
    let col = (state.sort_col != usize::MAX).then_some(state.sort_col);
    let at: Vec<usize> = fresh
        .iter()
        .map(|id| {
            let k = col.map(|col| key(id, col));
            old.partition_point(|o| {
                let by_key = match (&k, col) {
                    (Some(k), Some(col)) if state.sort_asc => key(o, col).cmp(k),
                    (Some(k), Some(col)) => k.cmp(&key(o, col)),
                    _ => Ordering::Equal,
                };
                by_key.then_with(|| id.cmp(o)).is_lt()
            })
        })
        .collect();
    let mut out = Vec::with_capacity(old.len() + fresh.len());
    let mut from = 0;
    for (id, at) in fresh.into_iter().zip(at) {
        out.extend_from_slice(&old[from..at.max(from)]);
        from = at.max(from);
        out.push(id);
    }
    out.extend_from_slice(&old[from..]);
    out
}

/// The ids of the Logger's rows that pass the filters, in the order of the
/// table. New rows are put among those there are; all of them are gone through
/// only when `key` differs (#1877).
fn logger_rows(app: &mut App, key: &crate::log_view::RowsKey) -> std::sync::Arc<Vec<u64>> {
    let log = &mut app.log;
    // Rows a worker evaluated join the ones there are.
    let ready = log.rules_ui.has_ready();
    let current = log.rows_cache.is_current(key);
    let from = if current { log.read_to } else { 0 };
    let (mut new, read_to, oldest, items) = {
        let mut state = log.store.lock();
        if current && state.logger.next_id == from && !ready {
            return log.rows_cache.rows().clone();
        }
        // A proxied row is read from its history item, as it is now.
        let items = state.items(&app.shared.history);
        let logger = &state.logger;
        let new: Vec<crate::logger::LogEntry> = logger
            .filter_from(&key.filter, from, &items)
            .into_iter()
            .rev()
            .filter(|e| key.in_scope(e) && key.task.is_none_or(|t| e.task == t))
            .filter(|e| app.bambdas.tables.logger.keeps(e.id))
            .collect();
        let oldest = logger.oldest_id().unwrap_or(0);
        (new, logger.next_id, oldest, items)
    };
    if current {
        log.rules_ui.forget_gone(oldest);
    } else {
        let col = log.table.sort_col;
        let by_cell = col != usize::MAX && col >= LOGGER_COLUMNS;
        log.rules_ui.forget_before(oldest, by_cell);
    }
    new.retain(|e| log.rules_ui.keeps(&app.shared, e));
    let ready = log.rules_ui.take_ready(oldest);
    let rules_ui = &log.rules_ui;
    let text = |e: &crate::logger::LogEntry, col: usize| {
        if col < LOGGER_COLUMNS {
            return logger_sort_text(e, col);
        }
        // A regex column; past them is the Bambda column.
        (rules_ui.verdict(e.id))
            .and_then(|v| v.cells.get(col - LOGGER_COLUMNS).cloned())
            .unwrap_or_else(|| e.note.clone())
    };
    if current {
        let mut old = std::mem::take(log.rows_cache.rows_mut());
        old.retain(|id| *id >= oldest);
        let new = new.iter().map(|e| e.id).chain(ready).collect();
        let rows = merge_log_rows(old, new, &log.table, |id, col| {
            let state = log.store.lock();
            (state.logger.get(*id, &items)).map_or_else(String::new, |e| text(&e, col))
        });
        *log.rows_cache.rows_mut() = rows;
    } else {
        table::sort_rows(&mut new, &log.table, text);
        let ids = new.iter().map(|e| e.id).collect();
        log.rows_cache.put(key, ids);
    }
    log.read_to = read_to;
    log.rows_cache.rows().clone()
}

/// Burp-style HTTP Logger view over the bounded `logger` engine. The tab name
/// is jar-grounded: build 52685 `burp.Zi96` addTab("Logger", ...) (Zi96.java:16).
pub(crate) fn logger_view(app: &mut App, ui: &mut Ui) {
    logger_view_of(app, ui, None);
}

/// The Logger's capture filter settings (Burp's "Capture filter" window):
/// which exchanges become rows at all. Changes apply to traffic from now on;
/// rows already captured stay.
fn capture_filter_body(ui: &mut Ui, f: &mut crate::logger::CaptureFilter) {
    ui.set_min_width(300.0);
    ui.checkbox(&mut f.capture_enabled, "Apply the capture filter");
    ui.add_enabled_ui(f.capture_enabled, |ui| {
        ui.separator();
        ui.label(RichText::new("By request type").strong());
        let t = &mut f.by_request_type;
        ui.checkbox(
            &mut t.capture_only_in_scope_items,
            "Capture only in-scope items",
        );
        ui.checkbox(
            &mut t.capture_only_parameterized_requests,
            "Capture only parameterized requests",
        );
        ui.checkbox(
            &mut t.discard_items_without_responses,
            "Discard items without responses",
        );
        ui.separator();
        ui.label(RichText::new("By MIME type").strong());
        let m = &mut f.by_mime_type;
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut m.capture_html, "HTML");
            ui.checkbox(&mut m.capture_script, "Script");
            ui.checkbox(&mut m.capture_xml, "XML");
            ui.checkbox(&mut m.capture_css, "CSS");
            ui.checkbox(&mut m.capture_other_text, "Other text");
            ui.checkbox(&mut m.capture_images, "Images");
            ui.checkbox(&mut m.capture_flash, "Flash");
            ui.checkbox(&mut m.capture_other_binary, "Other binary");
        });
        ui.separator();
        ui.label(RichText::new("By status code").strong());
        let s = &mut f.by_status_code;
        ui.horizontal(|ui| {
            ui.checkbox(&mut s.capture_2xx, "2xx");
            ui.checkbox(&mut s.capture_3xx, "3xx");
            ui.checkbox(&mut s.capture_4xx, "4xx");
            ui.checkbox(&mut s.capture_5xx, "5xx");
        });
        ui.separator();
        ui.label(RichText::new("By tool").strong());
        ui.horizontal_wrapped(|ui| {
            for tool in [
                "Proxy",
                "Repeater",
                "Intruder",
                "Scanner",
                "Sequencer",
                "Target",
                "Session",
                "Extensions",
            ] {
                let at = f
                    .by_tool
                    .dropped
                    .iter()
                    .position(|t| t.trim().eq_ignore_ascii_case(tool));
                let mut captured = at.is_none();
                if ui.checkbox(&mut captured, tool).changed() {
                    match at {
                        Some(i) => {
                            f.by_tool.dropped.remove(i);
                        }
                        None => f.by_tool.dropped.push(tool.to_string()),
                    }
                }
            }
        });
        ui.separator();
        ui.label(RichText::new("By search term").strong());
        let q = &mut f.by_search;
        ui.add(
            egui::TextEdit::singleline(&mut q.term)
                .hint_text("Capture only items containing")
                .desired_width(280.0),
        );
        ui.horizontal(|ui| {
            ui.checkbox(&mut q.regex, "Regex");
            ui.checkbox(&mut q.case_sensitive, "Case sensitive");
            ui.checkbox(&mut q.negative_search, "Negative search");
        });
    });
    ui.separator();
    if ui.button("Restore defaults").clicked() {
        *f = crate::logger::CaptureFilter::default();
    }
}

/// The Logger filter strip's words for the view filter: what the table is
/// narrowed to, or that it shows everything.
pub(crate) fn logger_view_summary(q: &crate::logger::LogQuery) -> String {
    let mut parts = Vec::new();
    if let Some(tool) = &q.tool {
        parts.push(format!("showing only {tool}"));
    }
    if let Some(class) = q.status_class {
        parts.push(format!("status {class}xx"));
    }
    if !q.mime.trim().is_empty() {
        parts.push(format!("MIME type containing \"{}\"", q.mime.trim()));
    }
    parts.extend(q.methods.summary());
    let t = &q.ticks;
    for (on, words) in [
        (t.in_scope_only, "in scope only"),
        (t.hide_without_response, "hiding items without a response"),
        (t.only_parameterized, "with parameters only"),
        (t.only_notes, "with notes only"),
        (t.only_highlighted, "highlighted only"),
    ] {
        if on {
            parts.push(words.into());
        }
    }
    if parts.is_empty() {
        "Showing all items".into()
    } else {
        let mut text = parts.join("; ");
        if let Some(first) = text.get_mut(0..1) {
            first.make_ascii_uppercase();
        }
        text
    }
}

/// What the Logger's filter strip opens: the view filter (which captured
/// rows the table shows) beside the capture filter.
fn logger_filter_popup(app: &mut App, ui: &mut Ui) {
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            ui.set_min_width(240.0);
            ui.label(RichText::new("View filter").strong());
            ui.label(
                RichText::new("Which captured rows the table shows.")
                    .size(12.0)
                    .color(theme::ink_dim()),
            );
            ui.add_space(4.0);
            ui.label("Tool");
            let tools: std::collections::BTreeSet<String> = {
                let state = app.log.store.lock();
                let names: std::collections::BTreeSet<&str> = state.logger.tools().collect();
                names.into_iter().map(str::to_string).collect()
            };
            ui.horizontal_wrapped(|ui| {
                ui.set_max_width(240.0);
                ui.selectable_value(&mut app.log.filter.tool, None, "All tools");
                for t in tools {
                    ui.selectable_value(&mut app.log.filter.tool, Some(t.clone()), t);
                }
            });
            ui.add_space(4.0);
            ui.label("Status code");
            ui.horizontal_wrapped(|ui| {
                ui.set_max_width(240.0);
                ui.selectable_value(&mut app.log.filter.status_class, None, "Any");
                for c in 1..=5u8 {
                    ui.selectable_value(
                        &mut app.log.filter.status_class,
                        Some(c),
                        format!("{c}xx"),
                    );
                }
            });
            ui.add_space(4.0);
            ui.label("MIME type contains");
            ui.add(
                egui::TextEdit::singleline(&mut app.log.filter.mime)
                    .hint_text("for example json")
                    .desired_width(160.0),
            );
            ui.add_space(4.0);
            crate::history_filter::method_ticks(ui, &mut app.log.filter.methods);
            ui.add_space(4.0);
            let ticks = &mut app.log.filter.ticks;
            ui.label("Request type");
            ui.checkbox(&mut ticks.in_scope_only, "Show only in-scope items");
            ui.checkbox(
                &mut ticks.hide_without_response,
                "Hide items without responses",
            );
            ui.checkbox(
                &mut ticks.only_parameterized,
                "Show only parameterized requests",
            );
            ui.add_space(4.0);
            ui.label("Annotation");
            ui.checkbox(&mut ticks.only_notes, "Show only items with notes");
            ui.checkbox(&mut ticks.only_highlighted, "Show only highlighted items");
            ui.add_space(6.0);
            if ui.button("Show all").clicked() {
                app.log.filter.methods = Default::default();
                app.log.filter.tool = None;
                app.log.filter.status_class = None;
                app.log.filter.mime.clear();
                app.log.filter.ticks = Default::default();
            }
        });
        ui.separator();
        ui.vertical(|ui| {
            ui.label(RichText::new("Capture filter").strong());
            ui.label(
                RichText::new("Which exchanges become rows, from now on.")
                    .size(12.0)
                    .color(theme::ink_dim()),
            );
            ui.add_space(4.0);
            capture_filter_body(ui, &mut app.log.store.lock().logger.capture);
        });
    });
}

/// Set the note of Logger row `id`: the team's when attached, else the row's.
fn set_logger_note(app: &mut App, id: u64, text: String) {
    let store = app.log.store.clone();
    let Some((uuid, before)) = net::logger_row(&app.shared, id).map(|e| (e.item_uuid, e.note))
    else {
        return;
    };
    let handled = uuid
        .as_deref()
        .is_some_and(|uuid| crate::team_ui::add_note(app, uuid, &text));
    if !handled && before != text {
        store.lock().logger.annotate(id, |m| m.note = text);
    }
}

/// The Logger, or with `task` a scan task's own Logger on the Dashboard:
/// only the rows that task's Scanner sent, as Burp scopes it.
pub(crate) fn logger_view_of(app: &mut App, ui: &mut Ui, task: Option<u64>) {
    let store = app.log.store.clone();
    // Burp's Logger (live 52685): a capture-filter bar with the "Logging on"
    // switch, then the log table and the message panes.
    ui.horizontal_wrapped(|ui| {
        // One strip for both filters, the pattern HTTP history and the
        // site map use (#1705): the summary, and a click opens the settings.
        let w = (ui.available_width() - 420.0).max(120.0);
        let label = format!(
            "\u{25BD}  Filter settings: {} | Capture: {}",
            logger_view_summary(&app.log.filter),
            store.lock().logger.capture_filter_text()
        );
        let strip = crate::history_filter::filter_strip(
            ui,
            w,
            &label,
            "Change what the Logger shows and what it captures",
        );
        egui::Popup::menu(&strip)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| logger_filter_popup(app, ui));
        ui.add_space(8.0);
        ui.add(
            egui::TextEdit::singleline(&mut app.log.filter.text)
                .hint_text("Search")
                .desired_width(180.0),
        );
        ui.add_space(6.0);
        ui.add(crate::history_filter::toggle(&mut store.lock().on));
        ui.label(
            RichText::new("Logging on")
                .size(12.5)
                .color(theme::ink_dim()),
        );
        let clear_log_id = egui::Id::unique("confirm_clear_log");
        if ui
            .add(egui::Button::new(RichText::new(theme::icon::TRASH).size(14.0)).frame(false))
            .on_hover_text("Clear log")
            .clicked()
        {
            crate::confirm::open(ui.ctx(), clear_log_id);
        }
        let logged = store.lock().logger.len();
        if crate::confirm::show(ui.ctx(), clear_log_id, || {
            crate::confirm::Confirm::remove("Clear log", logged, "log entry", "log entries")
        }) {
            store.lock().logger.clear();
            app.log.sel = None;
        }
        // L-04: export the rows the table shows (filtered, newest first).
        egui::menu::MenuButton::new("Export")
            .config(egui::menu::MenuConfig::new().close_behavior(
                crate::file_chooser::close_behavior(ui.ctx(), &["logger_export"]),
            ))
            .ui(ui, |ui| {
                if app.eng.log_export_path.is_empty() {
                    app.eng.log_export_path = crate::save_dir::default_path("webprobe-logger.csv");
                }
                ui.label("Save to");
                crate::file_chooser::path_field(
                    ui,
                    "logger_export",
                    &mut app.eng.log_export_path,
                    "webprobe-logger.csv",
                    350.0,
                    crate::file_chooser::Mode::Save,
                );
                // Rows still being evaluated would be missing from the file.
                let ready = !app.log.rules_ui.is_waiting();
                if ui
                    .add_enabled(ready, egui::Button::new("Export as CSV"))
                    .on_disabled_hover_text("Reading the messages of the rows")
                    .clicked()
                    && crate::export_guard::may_write(ui.ctx(), "logger", &app.eng.log_export_path)
                {
                    // L-04/R-16: the export writes the rows the table shows, so a
                    // Bambda filter applies here too.
                    let scope = app.log.scope(&app.shared);
                    let rows: Vec<crate::logger::LogEntry> = {
                        let mut state = store.lock();
                        let items = state.items(&app.shared.history);
                        let rows = state.logger.filter(&app.log.filter, &items);
                        rows.into_iter()
                            .rev()
                            .filter(|e| crate::log_view::in_scope(scope.as_ref(), e))
                            .filter(|e| task.is_none_or(|t| e.task == t))
                            .filter(|e| app.bambdas.tables.logger.keeps(e.id))
                            .collect()
                    };
                    let mut rows = rows;
                    let rules = store.lock().rules.clone();
                    app.log.rules_ui.compiled(&rules);
                    rows.retain(|e| app.log.rules_ui.keeps_now(&app.shared, e));
                    let csv = crate::logger::to_csv(&rows, history_time);
                    match std::fs::write(&app.eng.log_export_path, csv) {
                        Ok(()) => {
                            crate::save_dir::remember(&app.eng.log_export_path);
                            feedback::toast(
                                feedback::Level::Success,
                                webprobe_core::util::plurals(format!(
                                    "Exported {} row(s) to {}",
                                    rows.len(),
                                    crate::save_dir::full_path(&app.eng.log_export_path)
                                )),
                            );
                        }
                        Err(e) => {
                            feedback::toast(feedback::Level::Error, format!("Export failed: {e}"))
                        }
                    }
                    ui.close();
                }
            });
    });
    ui.add_space(6.0);
    crate::logger_rules_ui::bar(app, ui);
    // R-16: a Bambda filter or custom column for the Logger table.
    app.bambdas.ensure_loaded();
    {
        let shared = app.shared.clone();
        let stamp = {
            let logger = &store.lock().logger;
            webprobe_core::bambda_rows::Stamp {
                rows: logger.len(),
                last_id: logger.next_id.saturating_sub(1),
            }
        };
        let crate::bambda_ui::State {
            scripts, tables, ..
        } = &mut app.bambdas;
        crate::bambda_tables::bar(
            ui,
            crate::bambda_tables::Table::Logger,
            &mut tables.logger,
            scripts,
            stamp,
            || {
                webprobe_core::bambda_rows::log_snapshot(
                    &shared,
                    webprobe_core::bambda::MAX_TABLE_ROWS,
                )
            },
        );
    }
    let rules = store.lock().rules.clone();
    app.log.rules_ui.compiled(&rules);
    app.log.rules_ui.read_waiting(&app.shared);
    let rows_key = crate::log_view::RowsKey {
        rules,
        revision: store.lock().logger.revision,
        filter: app.log.filter.clone(),
        scope: app.log.scope(&app.shared),
        task,
        bambda: app.bambdas.tables.logger.filter_version(),
        sort: (app.log.table.sort_col, app.log.table.sort_asc),
    };
    let rows = logger_rows(app, &rows_key);
    if app.log.rules_ui.is_waiting() {
        // Rows wait for a worker, which is given them at the next frame.
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(50));
    }
    if rows.is_empty() {
        if !store.lock().logger.is_empty() {
            // Filtered out, not empty: the log still holds rows.
            ui.add_space(6.0);
            let text = if app.log.rules_ui.is_waiting() {
                crate::logger_rules_ui::waiting_text(app.log.rules_ui.waiting_rows())
            } else {
                "No Logger rows match the filter.".to_string()
            };
            ui.label(RichText::new(text).size(12.5).color(theme::ink_hint()));
            return;
        }
        ui.add_space(ui.available_height() * 0.25);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new(theme::icon::LIST_BULLETS).size(52.0).color(c(0x26649D)));
            ui.add_space(6.0);
            ui.label(RichText::new("Logger is empty").strong().size(16.0).color(theme::ink()));
            ui.add_space(6.0);
            ui.label(RichText::new("Logger displays the history of all HTTP traffic sent between WebProbe's tools and your target applications.").size(12.5).color(theme::ink_dim()));
        });
        return;
    }
    let mut cols = Vec::from(logger_columns());
    let rule_columns = app.log.rules_ui.column_labels();
    let rule_column_count = rule_columns.len();
    for label in rule_columns {
        cols.push(table::Column::new(label, 160.0));
    }
    let bambda_run = app.bambdas.tables.logger.column_run();
    let bambda_column = bambda_run.as_ref().map(|applied| {
        cols.push(table::Column::new(applied.label.clone(), 160.0));
        cols.len() - 1
    });
    // F-26: server-sequenced annotations when attached to a team server.
    let team_rows = crate::team_ui::row_map(app);
    let full = ui.available_height();
    egui_extras::StripBuilder::new(ui)
        .size(egui_extras::Size::relative(0.45))
        .size(egui_extras::Size::remainder())
        .vertical(|mut col| {
            col.cell(|ui| {
                let shift = ui.input(|i| i.modifiers.shift);
                if table::keyboard_select(ui.ctx(), &rows[..], &mut app.log.sel, &mut app.log.table, 20, |id| *id)
                    && let Some(id) = app.log.sel
                {
                    app.log.multi.click(&rows[..], id, false, shift);
                }
                let mut clicked = None;
                let mut st = app.log.table.clone();
                if st.hidden.is_empty() {
                    // `true` is shown.
                    st.hidden = LOGGER.map(|(.., shown)| shown).to_vec();
                }
                let mut pick = None;
                let mut menu: Option<(u64, &'static str)> = None;
                // #270: annotations set from the row menu, applied after the
                // table is drawn. A note is set once,
                // when its field closes, not on every key.
                let mut draft = app.log.note_draft.take();
                let mut drafting = false;
                let mut highlight_set: Option<(u64, Option<u8>)> = None;
                let sel = app.log.sel;
                let h = ui.available_height();
let view = st.view();
                // The history as of this frame, for the rows in view.
                let items = store.lock().items(&app.shared.history);
                table::table_body(
                    ui,
                    "logger_rows",
                    &cols,
                    &rows,
                    &mut st,
                    19.0,
                    h,
                    &mut |id, ui| {
                        // Only the rows in view are fetched.
                        let Some(e) = store.lock().logger.get(*id, &items) else {
                            return missing_row(ui, 19.0);
                        };
                        let rr = egui::Rect::from_min_size(
                            ui.cursor().min,
                            egui::vec2(ui.available_width(), 19.0),
                        );
                        // F-26: server-sequenced highlight when attached.
                        let hl = if team_rows.is_active() {
                            team_rows.highlight_of(e.item_uuid.as_deref())
                        } else {
                            e.highlight
                        };
                        // A colour set by hand wins over a highlight rule's.
                        let verdict = app.log.rules_ui.verdict(e.id);
                        let hl = hl.or_else(|| verdict.and_then(|v| v.colour));
                        let selected = sel == Some(e.id) || app.log.multi.ids.contains(&e.id);
                        if selected {
                            ui.painter().rect_filled(rr, 0.0, theme::selection_bg());
                            highlight_strip(ui, rr, hl);
                        } else if let Some(k) = hl {
                            ui.painter().rect_filled(rr, 0.0, highlight_colours(k).0);
                        }
                        // A highlighted row uses the colour's own ink, as in
                        // Proxy history; a selected row keeps the selection's.
                        let ink = match hl {
                            Some(k) if !selected => Some(highlight_colours(k).1),
                            _ => None,
                        };
                        let row = ui
                            .horizontal(|ui| {
                                let mut cells: Vec<_> = (0..LOGGER_COLUMNS)
                                    .map(|col| (col, logger_cell(&e, col), ink))
                                    .collect();
                                if team_rows.is_active() {
                                    let note = team_rows.note_of(e.item_uuid.as_deref());
                                    cells[LOGGER_COLUMNS - 1].1 = note.unwrap_or("").to_string();
                                }
                                for i in 0..rule_column_count {
                                    let text = verdict.and_then(|v| v.cells.get(i).cloned());
                                    cells.push((LOGGER_COLUMNS + i, text.unwrap_or_default(), ink));
                                }
                                if let Some(index) = bambda_column {
                                    cells.push((
                                        index,
                                        crate::bambda_tables::cell_text(
                                            bambda_run.as_deref().and_then(|a| a.cell(e.id)),
                                        ),
                                        None,
                                    ));
                                }
                                table::cells(
                                    ui,
                                    &cols,
                                    &view,
                                    19.0,
                                    &cells,
                                );
                            })
                            .response
                            .interact(egui::Sense::click());
                        let in_selection = app.log.multi.ids.contains(&e.id);
                        if row.clicked() || row.secondary_clicked() {
                            pick = Some(e.id);
                        }
                        // A right click on a selected row keeps the selection.
                        if row.clicked() || (row.secondary_clicked() && !in_selection) {
                            clicked = Some(e.id);
                        }
                        // Burp's Logger right-click menu: the same Send to /
                        // scan / scope / copy commands as Proxy history.
                        row.context_menu(|ui| {
                            ui.set_min_width(260.0);
                            ui.spacing_mut().item_spacing.y = 0.0;
                            ui.spacing_mut().button_padding.y = 4.0;
                            let several = app.log.multi.targets(&rows[..], e.id).len();
                            if several > 1 {
                                let head = format!("{several} items selected");
                                ui.label(RichText::new(head).strong().size(12.5));
                                ui.separator();
                            }
                            for (label, cmd) in LOGGER_MENU {
                                if label.is_empty() {
                                    ui.separator();
                                } else if menu_action(ui, label) {
                                    menu = Some((e.id, *cmd));
                                }
                            }
                            // The note field must survive a click into it:
                            // a menu closes on any click by default.
                            egui::containers::menu::SubMenuButton::new(
                                RichText::new("Add notes").size(13.0),
                            )
                            .config(
                                egui::containers::menu::MenuConfig::new()
                                    .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside),
                            )
                            .ui(ui, |ui| {
                                if draft.as_ref().is_none_or(|(id, _)| *id != e.id) {
                                    let note = if team_rows.is_active() {
                                        team_rows.my_note_of(e.item_uuid.as_deref())
                                    } else {
                                        &e.note
                                    };
                                    draft = Some((e.id, note.to_string()));
                                }
                                drafting = true;
                                team_rows.show_others(ui, e.item_uuid.as_deref());
                                let (_, text) = draft.as_mut().expect("set above");
                                let edit = ui
                                    .add_enabled(
                                        team_rows.blocked().is_none(),
                                        egui::TextEdit::singleline(text)
                                            .hint_text("Note for this row")
                                            .desired_width(240.0),
                                    )
                                    .on_disabled_hover_text(team_rows.blocked().unwrap_or(""));
                                if edit.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                {
                                    ui.close();
                                }
                            });
                            ui.menu_button(RichText::new("Highlight").size(13.0), |ui| {
                                for (k, name) in HIGHLIGHT_NAMES.iter().enumerate() {
                                    let (bg, _) = highlight_colours(k as u8);
                                    if ui
                                        .add(
                                            egui::Button::new(RichText::new(*name).size(13.0))
                                                .fill(bg),
                                        )
                                        .clicked()
                                    {
                                        highlight_set = Some((e.id, Some(k as u8)));
                                        ui.close();
                                    }
                                }
                                if ui.button(RichText::new("None").size(13.0)).clicked() {
                                    highlight_set = Some((e.id, None));
                                    ui.close();
                                }
                            });
                            ui.separator();
                            if menu_action(ui, "Copy URL") {
                                menu = Some((e.id, "copy_url"));
                            }
                            if menu_action(ui, "Copy as curl command (bash)") {
                                menu = Some((e.id, "copy_curl"));
                            }
                            if menu_action(ui, "Save item") {
                                menu = Some((e.id, "save_item"));
                            }
                        ui.separator();
crate::table::copy_menu(ui);
});
                    },
                );
                app.log.table = st;
                if pick.is_some() {
                    app.log.sel = pick;
                }
                if let Some(id) = clicked {
                    let held = ui.input(|i| i.modifiers);
                    app.log.multi.click(&rows[..], id, held.command, held.shift);
                    app.log.sel = app.log.multi.after_click(&rows[..], id);
                }
                if drafting {
                    app.log.note_draft = draft;
                } else if let Some((id, text)) = draft {
                    set_logger_note(app, id, text);
                }
                if let Some((id, k)) = highlight_set {
                    for id in app.log.multi.targets(&rows[..], id) {
                        let uuid = net::logger_row(&app.shared, id).and_then(|e| e.item_uuid);
                        let handled = uuid
                            .as_deref()
                            .is_some_and(|uuid| crate::team_ui::set_highlight(app, &[uuid], k));
                        if !handled {
                            store.lock().logger.annotate(id, |m| m.highlight = k);
                        }
                    }
                }
                if let Some((id, cmd)) = menu {
                    app.log.sel = Some(id);
                    let ids = app.log.multi.targets(&rows[..], id);
                    let entries: Vec<_> = (ids.iter())
                        .filter_map(|id| net::logger_row(&app.shared, *id))
                        .filter_map(|r| log_row_entry(&app.shared, &r))
                        .collect();
                    let gone = ids.len() - entries.len();
                    if gone > 0 {
                        let text = match ids.len() {
                            1 => "The message of this Logger row is no longer retained".into(),
                            n => format!("{gone} of the {n} messages are no longer retained"),
                        };
                        feedback::toast(feedback::Level::Warn, text);
                    }
                    match cmd {
                        "copy_url" | "copy_curl" => {
                            let ctx = ui.ctx().clone();
                            let text = match cmd {
                                "copy_url" => history_url,
                                _ => curl_command_of,
                            };
                            crate::item_commands::with_messages(app, entries, move |_, entries| {
                                let all: Vec<String> = entries.iter().map(text).collect();
                                if !all.is_empty() {
                                    ctx.copy_text(all.join("\n"));
                                }
                            });
                        }
                        "save_item" => {
                            crate::item_commands::with_messages(app, entries, |_, entries| {
                                if !entries.is_empty() {
                                    crate::save_as::ask(entries.iter().map(history::saved_item).collect());
                                }
                            });
                        }
                        _ if entries.is_empty() => {}
                        _ => logger_rows_command(app, entries, cmd),
                    }
                }
            });
            col.cell(|ui| {
                // A proxy row shows the history item it mirrors; a tool row
                // (Repeater, Intruder, Scanner, ...) carries its own messages.
                let row = app.log.sel.and_then(|id| net::logger_row(&app.shared, id));
                let item = row
                    .as_ref()
                    .and_then(|r| r.hist_id)
                    .and_then(|id| crate::detail_view::item_at_hand(&app.shared, id));
                // The history response is held as the stored Body (a cheap
                // handle), never copied: the pane previews a bounded prefix.
                let req = match (&item, &row) {
                    (Some(e), _) => Some(util::origin_form(&e.req_raw)),
                    (None, Some(r)) => r.request.as_deref().map(std::borrow::Cow::Borrowed),
                    (None, None) => None,
                };
                let hist_resp = item.as_ref().and_then(|e| e.resp_raw.clone());
                let interim = (item.as_ref())
                    .and_then(|e| crate::net::interim::of_history(&app.shared, e.id));
                let tool_resp = row.as_ref().and_then(|r| r.response.clone());
                let resp = logger_response(&hist_resp, &tool_resp);
                let entry = match (&item, &row) {
                    (Some(e), _) => Some(net::HistEntry::clone(e)),
                    (None, Some(r)) => log_row_entry(&app.shared, r),
                    (None, None) => None,
                };
                let menu = entry
                    .as_ref()
                    .map(|e| ViewMenu::new(app, "Logger", || e.clone()));
                // #1693: a stored history body is known without reading it.
                app.log.resp_pane.stable = hist_resp.as_ref().and_then(|b| b.stored_identity());
                app.log.resp_pane.for_page(|| match (&item, &row) {
                    (Some(e), _) => Some(page_source(e)),
                    (None, Some(r)) => Some(crate::render_tab::Source {
                        url: crate::render_tab::url_of(r.https, &r.host, r.port, &r.path),
                        at: Some(r.ts),
                    }),
                    (None, None) => None,
                });
                if row.as_ref().is_some_and(|r| r.truncated) {
                    // #1206: the stored message was cut at the capture cap.
                    let (requests, responses) = {
                        let logger = &store.lock().logger;
                        (logger.request_cap, logger.response_cap)
                    };
                    ui.label(
                        RichText::new(format!(
                            "Message truncated: Logger captures requests up to {} and responses up to {}",
                            crate::logger::size_label(requests),
                            crate::logger::size_label(responses)
                        ))
                        .size(12.0)
                        .color(theme::ink_dim()),
                    );
                }
                let h = ui.available_height().max(full * 0.5);
                egui_extras::StripBuilder::new(ui)
                    .size(egui_extras::Size::remainder())
                    .size(egui_extras::Size::remainder())
                    .horizontal(|mut s2| {
                        s2.cell(|ui| {
                            crate::view_menu::pane(menu.as_ref(), ui, "log_req", req.as_deref(), &mut app.log.req_pane, false, h, resp.is_some())
                        });
                        s2.cell(|ui| {
                            let used = interim_line(ui, "log_interim", interim.as_ref());
                            crate::view_menu::pane(menu.as_ref(), ui, "log_resp", resp, &mut app.log.resp_pane, true, h - used, resp.is_some())
                        });
                    });
                if let Some(menu) = menu {
                    menu.finish(app, ui.ctx());
                }
            });
        });
}

/// Saved request/response collection view. The tab name is jar-grounded:
/// build 52685 `burp.Zr86` setText("Organizer") (Zr86.java:612).
pub(crate) fn organizer_view(app: &mut App, ui: &mut Ui) {
    organizer_modals(app, ui.ctx());
    // Burp's Organizer (Community 2026.11.2, measured): a Collections rail
    // ("+ New", search, Inbox, then custom collections newest first, no count
    // badges) and the selected collection with About (custom only) and
    // Contents tabs.
    egui_extras::StripBuilder::new(ui)
        .size(egui_extras::Size::exact(280.0))
        .size(egui_extras::Size::remainder())
        .horizontal(|mut strip| {
            strip.cell(|ui| {
                let r = ui.max_rect();
                ui.painter().rect_filled(r, 0.0, theme::chrome());
                ui.painter().vline(
                    r.right(),
                    r.y_range(),
                    egui::Stroke::new(1.0, theme::line()),
                );
                ui.horizontal(|ui| {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("Collections")
                            .strong()
                            .size(14.0)
                            .color(theme::ink()),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(8.0);
                        if ui
                            .button(format!("{} New", theme::icon::PLUS))
                            .on_hover_text("New collection")
                            .clicked()
                        {
                            let (id, name) = {
                                let organizer_slot = app.shared.organizer();
                                let mut org = organizer_slot.lock();
                                let id = org.add_collection("");
                                let name = org
                                    .collections
                                    .iter()
                                    .find(|c| c.id == id)
                                    .map(|c| c.name.clone())
                                    .unwrap_or_default();
                                (id, name)
                            };
                            app.org.coll = id;
                            app.org.sel = None;
                            app.org.renaming = Some(id);
                            app.org.rename_buf = name;
                        }
                    });
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add_space(6.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut app.org.search)
                            .hint_text("Search")
                            .desired_width(250.0),
                    );
                });
                ui.add_space(6.0);
                // Inbox on top, then a separator, then custom collections
                // (newest first), matching Burp's rail. The Inbox shows an
                // orange dot when items arrived while it was not selected.
                let sel = app.org.coll == 0;
                let inbox_new = app.shared.organizer().lock().inbox_new;
                if rail_row(ui, theme::icon::TRAY, "Inbox", sel, inbox_new > 0 && !sel).clicked() {
                    app.org.coll = 0;
                    app.org.sel = None;
                }
                ui.add_space(2.0);
                let rr = ui.cursor();
                ui.painter().hline(
                    ui.max_rect().x_range(),
                    rr.top(),
                    egui::Stroke::new(1.0, theme::line()),
                );
                ui.add_space(4.0);
                let rail: Vec<(u64, String)> = {
                    let organizer_slot = app.shared.organizer();
                    let org = organizer_slot.lock();
                    org.collections
                        .iter()
                        .rev()
                        .map(|c| (c.id, c.name.clone()))
                        .collect()
                };
                for (id, name) in rail {
                    if app.org.renaming == Some(id) {
                        // A new collection starts with its name selected in an
                        // inline edit; Enter (or clicking away) accepts.
                        let len = app.org.rename_buf.chars().count();
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut app.org.rename_buf)
                                .desired_width(ui.available_width() - 12.0),
                        );
                        if ui.input(|i| i.key_pressed(egui::Key::Escape)) && resp.has_focus() {
                            app.org.renaming = None;
                        } else if resp.lost_focus() {
                            let buf = app.org.rename_buf.clone();
                            app.shared
                                .organizer()
                                .lock()
                                .rename_collection(id, &buf);
                            app.org.renaming = None;
                        } else if !resp.has_focus() {
                            resp.request_focus();
                            select_all_text(ui.ctx(), resp.id, len);
                        }
                        continue;
                    }
                    let sel = app.org.coll == id;
                    let resp = rail_row(ui, theme::icon::STACK_SIMPLE, &name, sel, false);
                    if resp.clicked() {
                        app.org.coll = id;
                        app.org.sel = None;
                    }
                    resp.context_menu(|ui| {
                        if ui.button("Create collection").clicked() {
                            let (nid, nname) = {
                                let organizer_slot = app.shared.organizer();
                                let mut org = organizer_slot.lock();
                                let nid = org.add_collection("");
                                let nname = org
                                    .collections
                                    .iter()
                                    .find(|c| c.id == nid)
                                    .map(|c| c.name.clone())
                                    .unwrap_or_default();
                                (nid, nname)
                            };
                            app.org.coll = nid;
                            app.org.sel = None;
                            app.org.renaming = Some(nid);
                            app.org.rename_buf = nname;
                            ui.close();
                        }
                        if ui.button("Rename collection").clicked() {
                            app.org.rename_modal = Some(id);
                            app.org.rename_buf = name.clone();
                            ui.close();
                        }
                        if ui.button("Duplicate collection").clicked() {
                            let nid = app
                                .shared
                                .organizer()
                                .lock()
                                .duplicate_collection(id);
                            if let Some(nid) = nid {
                                app.org.coll = nid;
                                app.org.sel = None;
                            }
                            ui.close();
                        }
                        // #930: the header's Share, from the rail too.
                        if ui.button("Share collection").clicked() {
                            if app.org.coll != id {
                                // The old collection's item is not shown any more.
                                app.org.coll = id;
                                app.org.sel = None;
                            }
                            app.org.share_modal = Some(id);
                            ui.close();
                        }
                        if ui.button("Delete collection").clicked() {
                            app.org.delete_modal = Some(id);
                            ui.close();
                        }
                    });
                }
            });
            strip.cell(|ui| {
                let cur = app
                    .shared
                    .organizer()
                    .lock()
                    .collections
                    .iter()
                    .find(|c| c.id == app.org.coll)
                    .map(|c| (c.name.clone(), c.description.clone()));
                if app.org.coll != 0 && cur.is_none() {
                    app.org.coll = 0;
                }
                if app.org.coll == 0 {
                    // Only when there is something to mark: any write makes
                    // the Contents rows stale.
                    let organizer_slot = app.shared.organizer();
                    let mut org = organizer_slot.lock();
                    if org.inbox_new > 0 {
                        org.mark_inbox_seen();
                    }
                }
                // Send to Organizer files into the selected collection.
                if app.org.tab_coll != app.org.coll {
                    app.org.tab_coll = app.org.coll;
                    app.org.tab = if app.org.coll == 0 { 0 } else { 1 };
                }
                let (name, is_inbox) = match &cur {
                    Some((n, _)) => (n.clone(), false),
                    None => ("Inbox".to_string(), true),
                };
                // #271: the status filter lives in egui's memory, not in an
                // `App` field (ADR 0002).
                let org_status_id = crate::org_view::status_filter_id();
                let mut org_status_filter: Option<crate::organizer::Status> =
                    ui.data_mut(|d| d.get_temp(org_status_id)).flatten();
                ui.horizontal(|ui| {
                    ui.add_space(10.0);
                    let icon = if is_inbox {
                        theme::icon::TRAY
                    } else {
                        theme::icon::STACK_SIMPLE
                    };
                    ui.label(
                        RichText::new(format!("{icon}  {name}"))
                            .strong()
                            .size(14.0)
                            .color(theme::ink()),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(8.0);
                        // #271: export the items shown (collection, search and
                        // status filter applied) as CSV.
                        egui::menu::MenuButton::new("Export").config(egui::menu::MenuConfig::new().close_behavior(crate::file_chooser::close_behavior(ui.ctx(), &["organizer_export"]))).ui(ui, |ui| {
                            let path_id = egui::Id::unique("org_export_path");
                            let mut path = ui.data_mut(|d| d.get_temp::<String>(path_id)).unwrap_or_else(|| {
                                crate::save_dir::default_path("webprobe-organizer.csv")
                            });
                            ui.label("Save to");
                            crate::file_chooser::path_field(ui, "organizer_export", &mut path, "webprobe-organizer.csv", 350.0, crate::file_chooser::Mode::Save);
                            ui.data_mut(|d| d.insert_temp(path_id, path.clone()));
                            if ui.button("Export as CSV").clicked()
                                && crate::export_guard::may_write(ui.ctx(), "organizer", &path)
                            {
                                let organizer_slot = app.shared.organizer();
                                let org = organizer_slot.lock();
                                let key = app.org.key(org.rev(), org_status_filter);
                                let shown: Vec<&crate::organizer::OrganizerItem> = org
                                    .list()
                                    .into_iter()
                                    .filter(|i| key.keeps(i))
                                    .collect();
                                let csv = crate::organizer::to_csv(&shown, history_time);
                                match std::fs::write(&path, csv) {
                                    Ok(()) => {
                                        crate::save_dir::remember(&path);
                                        feedback::toast(feedback::Level::Success, webprobe_core::util::plurals(format!("Exported {} item(s) to {}", shown.len(), crate::save_dir::full_path(&path))));
                                    }
                                    Err(e) => feedback::toast(feedback::Level::Error, format!("Export failed: {e}")),
                                }
                                ui.close();
                            }
                        });
                        let mut picked = org_status_filter;
                        egui::ComboBox::from_id_salt("org_status_filter")
                            .width(100.0)
                            .selected_text(picked.map_or("Any status", |s| s.label()))
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut picked, None, "Any status");
                                for status in crate::organizer::Status::ALL {
                                    ui.selectable_value(&mut picked, Some(status), status.label());
                                }
                            });
                        if picked != org_status_filter {
                            org_status_filter = picked;
                            ui.data_mut(|d| d.insert_temp(org_status_id, picked));
                        }
                        let methods = if app.org.by_method.is_all() {
                            "Any method"
                        } else {
                            "Some methods"
                        };
                        let button = egui::menu::MenuButton::new(methods).config(
                            egui::menu::MenuConfig::new()
                                .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside),
                        );
                        let (response, _) = button.ui(ui, |ui| {
                            crate::history_filter::method_ticks(ui, &mut app.org.by_method);
                        });
                        if let Some(hiding) = app.org.by_method.summary() {
                            response.on_hover_text(hiding);
                        }
                        if !is_inbox
                            && ui
                                .button(format!("{} Share", theme::icon::SHARE))
                                .on_hover_text("Share this collection")
                                .clicked()
                        {
                            app.org.share_modal = Some(app.org.coll);
                        }
                        if ui
                            .add_enabled(app.org.sel.is_some(), egui::Button::new("Delete"))
                            .clicked()
                        {
                            let ids = app.org.to_delete(&app.org.order());
                            crate::undo::delete_organizer_items(app, &ids);
                        }
                    });
                });
                let tabs: &[&str] = if is_inbox {
                    &["Contents"]
                } else {
                    &["About", "Contents"]
                };
                ui.horizontal(|ui| {
                    ui.add_space(8.0);
                    if let Some(t) = crate::msgpane::underline_tabs(
                        ui,
                        tabs,
                        if is_inbox { 0 } else { app.org.tab.min(1) },
                        13.0,
                    ) {
                        app.org.tab = t;
                    }
                });
                let r = ui.cursor();
                ui.painter().hline(
                    ui.max_rect().x_range(),
                    r.top(),
                    egui::Stroke::new(1.0, theme::line()),
                );
                ui.add_space(6.0);
                if !is_inbox && app.org.tab == 0 {
                    // About tab: the collection's (blank by default) description.
                    let Some((_, desc)) = cur.clone() else { return };
                    let mut desc = desc;
                    let resp = ui.add(
                        egui::TextEdit::multiline(&mut desc)
                            .hint_text("Add a description")
                            .desired_width(f32::INFINITY)
                            .desired_rows(10),
                    );
                    if resp.changed() {
                        app.shared
                            .organizer()
                            .lock()
                            .set_collection_description(app.org.coll, &desc);
                    }
                    return;
                }
                // Filtered, copied and sorted once per change of the Organizer
                // or of the view, not on every frame.
                let items = {
                    let organizer_slot = app.shared.organizer();
                    let org = organizer_slot.lock();
                    let key = app.org.key(org.rev(), org_status_filter);
                    let shown = key.clone();
                    app.org.rows.rows_for(key, || {
                        let items: Vec<crate::organizer::OrganizerItem> = org
                            .list()
                            .into_iter()
                            .filter(|i| shown.keeps(i))
                            .cloned()
                            .collect();
                        organizer_rows(items, &app.org.table, &mut app.org.columns)
                    })
                };
                let hidden = items.is_empty()
                    && app
                        .shared
                        .organizer()
                        .lock()
                        .items
                        .iter()
                        .any(|i| i.collection == app.org.coll);
                if hidden {
                    ui.add_space(ui.available_height() * 0.25);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new("All items are hidden by the current filter or search.")
                                .size(12.5)
                                .color(theme::ink_dim()),
                        );
                        if ui.button("Show all items").clicked() {
                            app.org.search.clear();
                            app.org.by_method = Default::default();
                            ui.data_mut(|d| {
                                d.insert_temp(org_status_id, None::<crate::organizer::Status>);
                            });
                        }
                    });
                    return;
                }
                if items.is_empty() {
                    ui.add_space(ui.available_height() * 0.25);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new(if is_inbox {
                                theme::icon::TRAY
                            } else {
                                theme::icon::STACK_SIMPLE
                            })
                            .size(52.0)
                            .color(c(0x26649D)),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(if is_inbox {
                                "Organizer inbox is empty".to_string()
                            } else {
                                format!("{name} is empty")
                            })
                            .strong()
                            .size(16.0)
                            .color(theme::ink()),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(if is_inbox {
                                "To get started, send a message to Organizer from anywhere in WebProbe (Ctrl+O)."
                            } else {
                                "Move or copy messages to this collection from the inbox."
                            })
                            .size(12.5)
                            .color(theme::ink_dim()),
                        );
                    });
                    return;
                }
                // #931: Burp's Contents columns, the same in the Inbox and
                // every collection; notes stay in the lower pane.
                let cols = ORGANIZER_COLUMNS.map(|(name, w)| table::Column::new(name, w));
                // Right-click move/copy targets: Inbox plus every other
                // custom collection.
                let targets: Vec<(u64, String)> = {
                    let organizer_slot = app.shared.organizer();
                    let org = organizer_slot.lock();
                    std::iter::once((0, "Inbox".to_string()))
                        .chain(org.collections.iter().map(|c| (c.id, c.name.clone())))
                        .filter(|(cid, _)| *cid != app.org.coll)
                        .collect()
                };
                let full = ui.available_height();
                egui_extras::StripBuilder::new(ui)
                    .size(egui_extras::Size::relative(0.4))
                    .size(egui_extras::Size::remainder())
                    .vertical(|mut col| {
                        col.cell(|ui| {
                            let mut st = app.org.table.clone();
                            let mut pick = None;
                            let mut act: Option<(u64, u8, u64)> = None;
                            // #271: status and highlight set from the row menu.
                            let mut status_set: Option<(u64, crate::organizer::Status)> = None;
                            let mut highlight_set: Option<(u64, Option<u8>)> = None;
                            let mut send_to: Option<(u64, &'static str)> = None;
                            let shift = ui.input(|i| i.modifiers.shift);
                            if table::keyboard_select(
                                ui.ctx(),
                                &items[..],
                                &mut app.org.sel,
                                &mut st,
                                20,
                                |(it, _)| it.id,
                            ) && let Some(id) = app.org.sel
                            {
                                app.org.multi.click(&app.org.order(), id, false, shift);
                            }
                            let sel = app.org.sel;
                            let multi = std::mem::take(&mut app.org.multi);
                            let h = ui.available_height();
let view = st.view();
                            table::table_body(
                                ui,
                                "org_rows",
                                &cols,
                                &items,
                                &mut st,
                                19.0,
                                h,
                                &mut |(it, ic), ui| {
                                    let rr = egui::Rect::from_min_size(
                                        ui.cursor().min,
                                        egui::vec2(ui.available_width(), 19.0),
                                    );
                                    let selected = sel == Some(it.id) || multi.ids.contains(&it.id);
                                    if selected {
                                        ui.painter().rect_filled(rr, 0.0, theme::selection_bg());
                                        highlight_strip(ui, rr, it.highlight);
                                    } else if let Some(k) = it.highlight {
                                        ui.painter().rect_filled(rr, 0.0, highlight_colours(k).0);
                                    }
                                    let ink = match it.highlight {
                                        Some(k) if !selected => Some(highlight_colours(k).1),
                                        _ => None,
                                    };
                                    let row = ui
                                        .horizontal(|ui| {
                                            table::cells(
                                                ui,
                                                &cols,
                                                &view,
                                                19.0,
                                                &it
                                                    .cells(ic, crate::timefmt::display_time)
                                                    .into_iter()
                                                    .enumerate()
                                                    .map(|(i, text)| (i, text, ink))
                                                    .collect::<Vec<_>>(),
                                            );
                                        })
                                        .response
                                        .interact(egui::Sense::click());
                                    if row.clicked() {
                                        pick = Some(it.id);
                                    }
                                    row.context_menu(|ui| {
                                        let several = multi.ids.len();
                                        if several > 1 && multi.ids.contains(&it.id) {
                                            let head = format!("{several} items selected");
                                            ui.label(RichText::new(head).strong().size(12.5));
                                            ui.separator();
                                        }
                                        // #933 slice 4: scan the item's message.
                                        for (label, cmd) in ORGANIZER_SCAN {
                                            if menu_action(ui, label) {
                                                send_to = Some((it.id, *cmd));
                                            }
                                        }
                                        ui.separator();
                                        // #933 slice 1: Burp's send-to entries.
                                        for (label, cmd) in ORGANIZER_SEND_TO {
                                            if menu_action(ui, label) {
                                                send_to = Some((it.id, *cmd));
                                            }
                                        }
                                        // #933 slice 5: the item in the browser.
                                        for (label, cmd) in ORGANIZER_BROWSER {
                                            if (*cmd != "show_browser" || !it.response.is_empty())
                                                && menu_action(ui, label)
                                            {
                                                send_to = Some((it.id, *cmd));
                                            }
                                        }
                                        ui.menu_button(RichText::new("Request in browser").size(13.0), |ui| {
                                            for (label, cmd) in ORGANIZER_REQUEST_IN_BROWSER {
                                                if menu_action(ui, label) {
                                                    send_to = Some((it.id, *cmd));
                                                }
                                            }
                                        });
                                        ui.separator();
                                        // #933 slice 2: copy, export and notes.
                                        for (label, cmd) in ORGANIZER_ITEM_ACTIONS {
                                            if menu_action(ui, label) {
                                                send_to = Some((it.id, *cmd));
                                            }
                                        }
                                        egui::menu::MenuButton::new("Export as CSV")
                                            .config(egui::menu::MenuConfig::new().close_behavior(
                                                crate::file_chooser::close_behavior(ui.ctx(), &["organizer_item_export"]),
                                            ))
                                            .ui(ui, |ui| {
                                                let pid = egui::Id::unique("organizer_item_export_path");
                                                let mut path: String = ui.data_mut(|d| d.get_temp(pid)).unwrap_or_else(|| {
                                                    crate::save_dir::default_path("webprobe-organizer-item.csv")
                                                });
                                                ui.label("Save to");
                                                crate::file_chooser::path_field(ui, "organizer_item_export", &mut path, "webprobe-organizer-item.csv", 320.0, crate::file_chooser::Mode::Save);
                                                if ui.button("Export").clicked()
                                                    && crate::export_guard::may_write(ui.ctx(), "organizer-item", path.trim())
                                                {
                                                    send_to = Some((it.id, "export_csv"));
                                                    ui.close();
                                                }
                                                ui.data_mut(|d| d.insert_temp(pid, path));
                                            });
                                        ui.separator();
                                        ui.menu_button("Status", |ui| {
                                            for status in crate::organizer::Status::ALL {
                                                if ui.selectable_label(it.status == status, status.label()).clicked() {
                                                    status_set = Some((it.id, status));
                                                    ui.close();
                                                }
                                            }
                                        });
                                        ui.menu_button("Highlight", |ui| {
                                            for (k, name) in HIGHLIGHT_NAMES.iter().enumerate() {
                                                let (bg, _) = highlight_colours(k as u8);
                                                if ui.add(egui::Button::new(*name).fill(bg)).clicked() {
                                                    highlight_set = Some((it.id, Some(k as u8)));
                                                    ui.close();
                                                }
                                            }
                                            if ui.button("None").clicked() {
                                                highlight_set = Some((it.id, None));
                                                ui.close();
                                            }
                                        });
                                        ui.separator();
                                        ui.menu_button("Move to", |ui| {
                                            for (cid, cname) in &targets {
                                                if ui.button(cname).clicked() {
                                                    act = Some((it.id, 0, *cid));
                                                    ui.close();
                                                }
                                            }
                                        });
                                        ui.menu_button("Copy to", |ui| {
                                            for (cid, cname) in &targets {
                                                if ui.button(cname).clicked() {
                                                    act = Some((it.id, 1, *cid));
                                                    ui.close();
                                                }
                                            }
                                        });
                                    ui.separator();
crate::table::copy_menu(ui);
});
                                },
                            );
                            app.org.table = st;
                            app.org.multi = multi;
                            let order = app.org.order();
                            app.org.multi.retain_visible(&order);
                            if let Some(id) = pick {
                                let held = ui.input(|i| i.modifiers);
                                app.org.click(&order, id, held.command, held.shift);
                            }
                            // Extension hotkeys of the Organizer entries:
                            // on the selected item, while no text field
                            // has the keyboard.
                            if let Some(id) = app.org.sel
                                && !ui.ctx().egui_wants_keyboard_input()
                                && let Some(item) = app
                                    .shared
                                    .organizer()
                                    .lock()
                                    .items
                                    .iter()
                                    .find(|i| i.id == id)
                                    .cloned()
                            {
                                crate::ext_menu::hotkeys(ui, &app.shared, "ORGANIZER_ENTRIES", None, move || {
                                    let (host, port, https) = item.http_service();
                                    Some(webprobe_core::ext_host::MenuContext {
                                        tool: "Organizer".into(),
                                        // No dedicated InvocationType for the
                                        // Organizer in this Montoya build; the
                                        // bridge falls back to PROXY_HISTORY.
                                        invocation: "ORGANIZER_ENTRIES".into(),
                                        messages: vec![webprobe_core::ext_host::MenuMessage {
                                            request: item.request_bytes().to_vec(),
                                            response: (!item.response.is_empty())
                                                .then(|| item.response_bytes().to_vec()),
                                            service: webprobe_core::ext_host::HttpService::new(
                                                &host, port, https,
                                            ),
                                            ..Default::default()
                                        }],
                                        editor: None,
                                        ..Default::default()
                                    })
                                });
                            }
                            if let Some((id, cmd)) = send_to {
                                let ids = app.org.multi.targets(&order, id);
                                organizer_items_action(app, ui.ctx(), &ids, id, cmd);
                            }
                            if let Some((id, status)) = status_set {
                                for id in app.org.multi.targets(&order, id) {
                                    app.shared.organizer().lock().set_status(id, status);
                                }
                            }
                            if let Some((id, k)) = highlight_set {
                                for id in app.org.multi.targets(&order, id) {
                                    app.shared.organizer().lock().set_highlight(id, k);
                                }
                            }
                            if let Some((item_id, kind, cid)) = act {
                                {
                                    let organizer_slot = app.shared.organizer();
                                    let mut org = organizer_slot.lock();
                                    for id in app.org.multi.targets(&order, item_id) {
                                        if kind == 0 {
                                            org.move_item(id, cid);
                                        } else {
                                            org.copy_item(id, cid);
                                        }
                                    }
                                }
                                if kind == 0 {
                                    app.org.sel = None;
                                }
                            }
                        });
                        col.cell(|ui| {
                            let Some(id) = app.org.sel else { return };
                            let Some(mut item) =
                                app.shared.organizer().lock().get(id).cloned()
                            else {
                                return;
                            };
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Notes").size(12.5).color(theme::ink()));
                                let notes = ui.add(
                                    egui::TextEdit::singleline(&mut item.note)
                                        .desired_width(ui.available_width() - 10.0),
                                );
                                // #933: "Add notes" puts the caret here.
                                if ui.data_mut(|d| d.remove_temp::<bool>(org_notes_focus_id())).unwrap_or(false) {
                                    notes.request_focus();
                                }
                                if notes.changed() {
                                    app.shared
                                        .organizer()
                                        .lock()
                                        .set_note(id, &item.note);
                                }
                            });
                            let menu = ViewMenu::new(app, "Organizer", || organizer_entry(&item));
                            let h = ui.available_height().max(full * 0.5);
                            egui_extras::StripBuilder::new(ui)
                                .size(egui_extras::Size::remainder())
                                .size(egui_extras::Size::remainder())
                                .horizontal(|mut s2| {
                                    let req = (!item.request.is_empty())
                                        .then(|| item.request_bytes());
                                    let resp = (!item.response.is_empty())
                                        .then(|| item.response_bytes());
                                    s2.cell(|ui| {
                                        crate::view_menu::pane(Some(&menu), ui, "org_req", req, &mut app.org.req_pane, false, h, resp.is_some())
                                    });
                                    s2.cell(|ui| {
                                        crate::view_menu::pane(Some(&menu), ui, "org_resp", resp, &mut app.org.resp_pane, true, h, resp.is_some())
                                    });
                                });
                            menu.finish(app, ui.ctx());
                        });
                    });
            });
        });
}

/// One row in the Organizer's left rail: icon plus name, no count badge.
/// `dot` draws Burp's orange new-item marker on the right.
fn rail_row(ui: &mut Ui, icon: &str, name: &str, sel: bool, dot: bool) -> egui::Response {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 22.0), egui::Sense::click());
    if sel {
        ui.painter().rect_filled(rect, 0.0, theme::selection_bg());
    }
    ui.painter().text(
        rect.left_center() + egui::vec2(8.0, 0.0),
        egui::Align2::LEFT_CENTER,
        format!("{icon}  {name}"),
        egui::FontId::proportional(12.5),
        theme::ink(),
    );
    if dot {
        ui.painter().circle_filled(
            rect.right_center() - egui::vec2(14.0, 0.0),
            3.5,
            theme::accent(),
        );
    }
    resp
}

/// Select the whole text of a focused edit, as Burp's inline rename does.
fn select_all_text(ctx: &egui::Context, id: egui::Id, len: usize) {
    if let Some(mut state) = egui::TextEdit::load_state(ctx, id) {
        state
            .cursor
            .set_char_range(Some(egui::text::CCursorRange::two(
                egui::text::CCursor::new(0),
                egui::text::CCursor::new(len),
            )));
        state.store(ctx, id);
    }
}

/// Organizer collection modals (Burp 2026.11.2 wording): rename, delete
/// confirmation, and the share sheet.
fn organizer_modals(app: &mut App, ctx: &egui::Context) {
    if let Some(id) = app.org.rename_modal {
        let mut open = true;
        let mut cancel = false;
        let mut done = false;
        let (_, enter) = crate::dialog::window("Rename collection")
            .default_pos(crate::theme::window_pos(ctx))
            .resizable(false)
            .show_dialog_enter(ctx, &mut open, |ui| {
                ui.label(
                    RichText::new("Enter the new collection name.")
                        .size(12.5)
                        .color(theme::ink()),
                );
                ui.add_space(4.0);
                let len = app.org.rename_buf.chars().count();
                let resp = ui
                    .add(egui::TextEdit::singleline(&mut app.org.rename_buf).desired_width(280.0));
                if !resp.has_focus() && !resp.lost_focus() {
                    resp.request_focus();
                    select_all_text(ctx, resp.id, len);
                }
                let mut commit = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Rename").clicked() {
                            commit = true;
                        }
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                    });
                });
                if commit {
                    let buf = app.org.rename_buf.clone();
                    app.shared.organizer().lock().rename_collection(id, &buf);
                    done = true;
                }
            });
        // Enter with the keyboard outside the name field: Rename, the
        // default button.
        if enter && open && !cancel && !done {
            let buf = app.org.rename_buf.clone();
            app.shared.organizer().lock().rename_collection(id, &buf);
            done = true;
        }
        if !open || cancel || done {
            app.org.rename_modal = None;
        }
    }
    if let Some(id) = app.org.delete_modal {
        // The shared confirmation dialog (#1700): Enter deletes, Escape
        // cancels.
        let answer = crate::confirm::dialog(
            ctx,
            &crate::confirm::Confirm {
                title: "Delete collection".into(),
                question: "Are you sure you want to delete this collection?".into(),
                detail: "Its items move to the Inbox.".into(),
                action: "Delete".into(),
            },
        );
        let done = answer == Some(true);
        if done {
            // The collection goes; its items move to the Inbox (D-CEO-02),
            // they are not deleted.
            app.shared.organizer().lock().remove_collection(id);
            if app.org.coll == id {
                app.org.coll = 0;
                app.org.sel = None;
            }
        }
        if answer.is_some() {
            app.org.delete_modal = None;
        }
    }
    if let Some(id) = app.org.share_modal {
        let mut cancel = false;
        let organizer = app.shared.organizer();
        let organizer = organizer.lock();
        let key = (id, organizer.rev());
        let export = (app.org.shared).rows_for(key, || collection_json(&organizer, id));
        drop(organizer);
        let Some(export) = export.as_deref() else {
            app.org.share_modal = None;
            return;
        };
        let mut open = true;
        crate::dialog::window("Share collection")
            .default_pos(crate::theme::window_pos(ctx))
            .default_size(egui::vec2(420.0, 320.0))
            .show_dialog(ctx, &mut open, |ui| {
                ui.label(
                    RichText::new(SHARE_COLLECTION_NOTE)
                        .size(12.5)
                        .color(theme::ink_dim()),
                );
                ui.add_space(4.0);
                let avail = ui.available_height() - 30.0;
                egui::ScrollArea::vertical()
                    .max_height(avail)
                    .show(ui, |ui| {
                        let mut text = export;
                        ui.add(
                            egui::TextEdit::multiline(&mut text)
                                .desired_width(f32::INFINITY)
                                .font(egui::TextStyle::Monospace),
                        );
                    });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Copy to clipboard").clicked() {
                            ctx.copy_text(export.to_string());
                            feedback::toast(
                                feedback::Level::Success,
                                "Collection copied to the clipboard".to_string(),
                            );
                        }
                        if ui.button("Close").clicked() {
                            cancel = true;
                        }
                    });
                });
            });
        if !open || cancel {
            app.org.share_modal = None;
        }
    }
}

/// Collection `id` as the JSON that is shared; `None` when it is gone.
fn collection_json(org: &crate::organizer::Organizer, id: u64) -> Option<String> {
    let c = org.collections.iter().find(|c| c.id == id);
    let items: Vec<serde_json::Value> = org
        .items
        .iter()
        .filter(|i| Some(i.collection) == c.map(|c| c.id))
        .map(|i| {
            let mut shared = serde_json::json!({
                "name": i.name,
                "note": i.note,
                "request": i.request,
                "response": i.response,
                "created": i.created,
            });
            // The exact bytes of a message that is not text.
            for (key, raw) in [
                ("request_b64", &i.request_raw),
                ("response_b64", &i.response_raw),
            ] {
                if let Some(raw) = raw {
                    shared[key] = util::b64_encode(raw).into();
                }
            }
            shared
        })
        .collect();
    c.map(|c| {
        serde_json::to_string_pretty(&serde_json::json!({
            "name": c.name,
            "description": c.description,
            "items": items,
        }))
        .unwrap_or_default()
    })
}

/// What the Share collection dialog says (#930): sharing is a local JSON
/// copy; nothing is uploaded anywhere.
pub(crate) const SHARE_COLLECTION_NOTE: &str = "Copy this JSON to share the collection; nothing is uploaded. Send it to the person you want to share it with.";

/// The response the Logger pane shows: the mirrored history entry's stored
/// body or the tool row's own copy, borrowed as is (no whole-body copy; the
/// pane previews a bounded prefix).
fn logger_response<'a>(
    hist: &'a Option<webprobe_core::body::Body>,
    tool: &'a Option<webprobe_core::body::Body>,
) -> Option<&'a [u8]> {
    hist.as_deref().or(tool.as_deref())
}

#[cfg(test)]
mod logger_selection_tests {
    use super::*;

    /// #930: the Share dialog says plainly that sharing uploads nothing.
    #[test]
    fn share_note_says_nothing_is_uploaded() {
        assert!(SHARE_COLLECTION_NOTE.contains("Copy this JSON"));
        assert!(SHARE_COLLECTION_NOTE.contains("nothing is uploaded"));
        // No other claim about uploading, which could contradict it.
        assert_eq!(SHARE_COLLECTION_NOTE.matches("upload").count(), 1);
        // The dialog shows this constant, not a copy of the text.
        let src = include_str!("views.rs");
        assert!(src.contains("RichText::new(SHARE_COLLECTION_NOTE)"));
    }

    #[test]
    fn logger_selection_borrows_the_response_instead_of_copying_it() {
        let body: webprobe_core::body::Body = vec![7u8; 8 * 1024 * 1024].into();
        let hist = Some(body.clone());
        let shown = logger_response(&hist, &None).unwrap();
        assert_eq!(shown.as_ptr(), body.as_ptr(), "same bytes, no copy");
        assert_eq!(shown.len(), body.len());
        let tool: Option<webprobe_core::body::Body> = Some(vec![1u8, 2, 3].into());
        assert_eq!(logger_response(&None, &tool), Some(&[1u8, 2, 3][..]));
        assert_eq!(logger_response(&None, &None), None);
    }
}

/// The Organizer Contents columns, Burp's set and order (#931), with their
/// starting widths.
pub(crate) const ORGANIZER_COLUMNS: [(&str, f32); 11] = [
    (crate::organizer::COLUMNS[0], 50.0),
    (crate::organizer::COLUMNS[1], 140.0),
    (crate::organizer::COLUMNS[2], 90.0),
    (crate::organizer::COLUMNS[3], 80.0),
    (crate::organizer::COLUMNS[4], 70.0),
    (crate::organizer::COLUMNS[5], 180.0),
    (crate::organizer::COLUMNS[6], 220.0),
    (crate::organizer::COLUMNS[7], 160.0),
    (crate::organizer::COLUMNS[8], 90.0),
    (crate::organizer::COLUMNS[9], 90.0),
    (crate::organizer::COLUMNS[10], 80.0),
];

/// The Contents table's rows: each item with its parsed columns (from
/// `cache` when it has them), sorted as `state` says.
pub(crate) fn organizer_rows(
    items: Vec<crate::organizer::OrganizerItem>,
    state: &table::TableState,
    cache: &mut crate::organizer::ColumnCache,
) -> Vec<(
    crate::organizer::OrganizerItem,
    crate::organizer::ItemColumns,
)> {
    if cache.len() > 100_000 {
        cache.clear();
    }
    let mut rows: Vec<_> = items
        .into_iter()
        .map(|i| {
            let key = (i.request.len(), i.response.len());
            let cols = match cache.get(&i.id) {
                Some((k, c)) if *k == key => c.clone(),
                _ => {
                    let c = i.columns();
                    cache.insert(i.id, (key, c.clone()));
                    c
                }
            };
            (i, cols)
        })
        .collect();
    table::sort_rows(&mut rows, state, |(it, ic), col| {
        organizer_sort_key(it, ic, col)
    });
    rows
}

/// The sort key of an Organizer row in column `col` of [`ORGANIZER_COLUMNS`].
pub(crate) fn organizer_sort_key(
    it: &crate::organizer::OrganizerItem,
    ic: &crate::organizer::ItemColumns,
    col: usize,
) -> String {
    match col {
        0 => format!("{:020}", it.id),
        1 => format!("{:020}", it.created),
        2 => it.status.label().to_string(),
        3 => it.tool.clone(),
        4 => ic.method.clone(),
        5 => ic.host.clone(),
        6 => ic.path.clone(),
        7 => ic.query.clone(),
        8 => format!("{:020}", ic.params),
        9 => ic.status_code.clone(),
        _ => format!("{:020}", it.response_bytes().len()),
    }
}

#[cfg(test)]
mod organizer_column_tests {
    use crate::organizer::{ItemColumns, Organizer};

    /// #931: Burp's columns, and the parsed values behind them: method,
    /// host, path and query from the request, URL + form body + cookie
    /// parameters, the response's status code, and the tool it came from.
    #[test]
    fn organizer_rows_show_burps_parsed_columns() {
        assert_eq!(
            super::ORGANIZER_COLUMNS.map(|(n, _)| n),
            [
                "#",
                "Time",
                "Status",
                "Tool",
                "Method",
                "Host",
                "Path",
                "Query",
                "Param count",
                "Status code",
                "Length"
            ]
        );
        let mut org = Organizer::default();
        let id = org.add_with_service(
            "POST /login",
            "",
            "POST http://app.test/login?next=/home&x=1 HTTP/1.1\r\nHost: app.test\r\nCookie: s=1; t=2\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=a&pass=b",
            "HTTP/1.1 302 Found\r\nLocation: /home\r\n\r\n",
            1,
            "app.test",
            443,
            true,
        );
        org.set_tool(id, "Proxy");
        let it = org.items.iter().find(|i| i.id == id).unwrap().clone();
        assert_eq!(it.tool, "Proxy");
        assert_eq!(
            it.columns(),
            ItemColumns {
                method: "POST".into(),
                host: "app.test".into(),
                path: "/login".into(),
                query: "next=/home&x=1".into(),
                params: 6,
                status_code: "302".into(),
            }
        );
        let id2 = org.add("GET /", "", "GET / HTTP/1.1\r\nHost: b.test\r\n\r\n", "", 2);
        let c = org.items.iter().find(|i| i.id == id2).unwrap().columns();
        assert_eq!(
            (c.params, c.status_code.as_str(), c.query.as_str()),
            (0, "", "")
        );
        // The table's rows, through the same path the tab uses: sorted by
        // Param count, numerically, and shown with these cells.
        let mut org = Organizer::default();
        for (n, q) in [
            (1, "?a=1"),
            (2, "?a=1&b=2&c=3&d=4&e=5&f=6&g=7&h=8&i=9&j=10"),
            (3, "?a=1&b=2"),
        ] {
            org.add(
                &n.to_string(),
                "",
                &format!("GET /x{q} HTTP/1.1\r\nHost: h\r\n\r\n"),
                "",
                n,
            );
        }
        let state = crate::table::TableState {
            sort_col: 8,
            sort_asc: true,
            ..crate::table::TableState::sorted()
        };
        let mut cache = crate::organizer::ColumnCache::new();
        let rows = super::organizer_rows(org.items, &state, &mut cache);
        let counts: Vec<usize> = rows.iter().map(|(_, c)| c.params).collect();
        assert_eq!(counts, [1, 2, 10]);
        assert_eq!(cache.len(), 3);
        let (most, most_cols) = &rows[2];
        assert_eq!(
            most.cells(most_cols, |t| format!("t{t}")),
            [
                "2",
                "t2",
                "New",
                "",
                "GET",
                "h",
                "/x",
                "a=1&b=2&c=3&d=4&e=5&f=6&g=7&h=8&i=9&j=10",
                "10",
                "",
                ""
            ]
            .map(String::from)
        );
        // Sorting by Param count is numeric.
        let k = |n: usize| {
            super::organizer_sort_key(
                &it,
                &ItemColumns {
                    params: n,
                    ..Default::default()
                },
                8,
            )
        };
        assert!(k(9) < k(10));
    }
}

#[cfg(test)]
mod logger_column_tests {
    use crate::logger::LogEntry;

    /// UG-19: the path without its query, the query on its own, and nothing
    /// for a number that is not known.
    #[test]
    fn logger_rows_show_the_query_the_parameters_and_the_response_time() {
        let shown = |e: &LogEntry| -> Vec<(String, String)> {
            let cells = (0..super::LOGGER_COLUMNS).map(|col| super::logger_cell(e, col));
            let labels = super::logger_columns().map(|c| c.label);
            labels.into_iter().zip(cells).collect()
        };
        let cell = |e: &LogEntry, label: &str| {
            let found = shown(e).into_iter().find(|(l, _)| l == label);
            found.expect("a column").1
        };
        let mut e = LogEntry {
            path: "/a?x=1&next=/b?c".into(),
            note: "mine".into(),
            param_count: Some(2),
            timing: Some(webprobe_core::hist::Timing {
                start_nanos: Some(41_900_000),
                end_nanos: Some(55_000_000),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(cell(&e, "Path"), "/a");
        assert_eq!(cell(&e, "Query"), "x=1&next=/b?c");
        assert_eq!(cell(&e, "Param count"), "2");
        assert_eq!(cell(&e, "Start response timer"), "41");
        assert_eq!(cell(&e, "End response timer"), "55");
        assert_eq!(cell(&e, "Notes"), "mine");
        (e.host, e.port, e.https) = ("a.test".into(), 8443, true);
        e.path = "/js/app.min.js?v=1".into();
        assert_eq!(cell(&e, "Protocol"), "https");
        assert_eq!(cell(&e, "Port"), "8443");
        assert_eq!(cell(&e, "URL"), "https://a.test:8443/js/app.min.js?v=1");
        assert_eq!(cell(&e, "Extension"), "js");
        (e.path, e.param_count, e.timing) = ("/a".into(), None, None);
        for blank in [
            "Extension",
            "Query",
            "Param count",
            "Start response timer",
            "End response timer",
        ] {
            assert_eq!(cell(&e, blank), "", "{blank}");
        }
    }
}

#[cfg(test)]
mod logger_sort_tests {
    use super::{LOGGER, LoggerColumn, logger_sort_text};
    use crate::logger::LogEntry;

    #[test]
    fn numbers_are_sorted_by_their_value() {
        let of = |port: u16, params: Option<u32>| LogEntry {
            port,
            param_count: params,
            ..Default::default()
        };
        let sorted_by = |column: LoggerColumn, e: &LogEntry| {
            let col = LOGGER.iter().position(|(c, ..)| *c == column).unwrap();
            logger_sort_text(e, col)
        };
        let port = |n| sorted_by(LoggerColumn::Port, &of(n, None));
        assert!(port(80) < port(443) && port(443) < port(8080));
        let params = |n| sorted_by(LoggerColumn::Params, &of(80, n));
        assert!(params(None) < params(Some(0)) && params(Some(9)) < params(Some(10)));
    }
}

/// The Logger's MIME type cell (#1704): the short label HTTP history shows
/// (JSON, HTML, script) for a Content-Type it knows, else the media type
/// without its parameters. The filter still matches the full header value.
pub(crate) fn logger_mime_label(content_type: &str) -> String {
    let label = webprobe_core::mime::burp_mime(content_type, b"");
    if !label.is_empty() {
        return label.to_string();
    }
    content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_string()
}
