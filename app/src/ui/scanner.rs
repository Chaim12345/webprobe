// Split from ui.rs (L5, issue #35). Item bodies unchanged; visibility
// promoted to pub(crate) where siblings across the split need access.

use super::*;

pub(crate) fn mr_table(ui: &mut Ui, app: &mut App, request_side: bool) {
    let saved = if request_side {
        app.shared.mr.request.lock().clone()
    } else {
        app.shared.mr.response.lock().clone()
    };
    let fields = |ui: &mut Ui, rules: &mut Vec<webprobe_core::rules::MrRule>| {
        crate::rules_ui::rules_editor(ui, rules, request_side);
    };
    let (name, shared) = match request_side {
        true => ("mr_request_rules", app.shared.clone()),
        false => ("mr_response_rules", app.shared.clone()),
    };
    // Recompiled only after an actual edit: this runs every frame.
    crate::widgets::settled(ui, name, &saved.rules().to_vec(), fields, move |rules| {
        let compiled = std::sync::Arc::new(webprobe_core::rules::CompiledMrRules::new(rules));
        if request_side {
            *shared.mr.request.lock() = compiled;
        } else {
            *shared.mr.response.lock() = compiled;
        }
    });
}

/// Burp's message area under the history table: Request over Response on the
/// left, the Inspector (or Notes) panel and the vertical dock on the right.
pub(crate) fn detail(app: &mut App, ui: &mut Ui) {
    // Burp shows the request in origin form even when the browser sent it to
    // the proxy in absolute form. Entry and origin form are kept between
    // frames (handles: bodies are shared, the request is one shared slice).
    let (entry, req, orig_req) = match app.detail.shown_entry(&app.shared, app.hist.sel) {
        Some(s) => (
            Some(s.entry.clone()),
            Some(s.req.clone()),
            s.orig_req.clone(),
        ),
        None => (None, None, None),
    };
    let resp = entry.as_ref().and_then(|e| e.resp_raw.clone());
    let interim = (entry.as_ref()).and_then(|e| crate::net::interim::of_history(&app.shared, e.id));
    // #942: when rules or extensions changed the message, Burp offers the
    // original beside the auto-modified one; the panes and the Inspector
    // show the side picked.
    let orig_resp = entry.as_ref().and_then(|e| e.orig_resp.clone());
    let (has_orig_req, has_orig_resp) = (orig_req.is_some(), orig_resp.is_some());
    app.detail.follow_original_selection(app.hist.sel);
    // #1693: a stored body is known by its place in the store, so the panes
    // need not fingerprint the message on every frame. The request pane
    // shows the origin form of the body picked here, and of nothing else.
    app.detail.req_pane.stable =
        entry
            .as_ref()
            .and_then(|e| match (&e.orig_req, app.detail.req_original) {
                (Some(o), true) => o.stored_identity(),
                _ => e.req_raw.stored_identity(),
            });
    let req = shown_message(req, orig_req, app.detail.req_original);
    let resp = shown_message(resp, orig_resp, app.detail.resp_original);
    app.detail.resp_pane.stable = resp.as_ref().and_then(|b| b.stored_identity());
    app.detail
        .resp_pane
        .for_page(|| entry.as_ref().map(page_source));
    // The extensions' message editors have the message shown (#1769).
    if let Some(e) = &entry {
        let size = e.resp_raw.as_ref().map_or(0, |r| r.len());
        let stored = e.resp_raw.as_ref().and_then(|r| r.stored_identity());
        let shown = crate::ext_follow::Shown {
            tool: "Proxy",
            target: format!("history:{}:{}", app.shared.history.loads(), e.id),
            version: stored.unwrap_or((size, usize::MAX)),
            text: None,
        };
        app.ext.follow.show(&app.shared, ui.ctx(), shown, || {
            let e = e.clone();
            move |shared: &crate::net::Shared| {
                crate::ext_follow::fits(e.req_raw.len(), size)
                    .then(|| crate::ext_menu::message_of(shared, &e, false))
            }
        });
    }
    let shown = |response| {
        (entry.as_ref())
            .map(|_| app.ext.follow.editors(response))
            .unwrap_or_default()
    };
    (app.detail.req_pane.editors, app.detail.resp_pane.editors) = (shown(false), shown(true));
    let has_response = resp.is_some();
    let menu = entry.as_ref().map(|e| {
        let detail = &app.detail;
        let (req_original, resp_original) = (detail.req_original, detail.resp_original);
        crate::view_menu::ViewMenu::new(app, "Proxy", move || {
            // The side on screen, when the proxy changed the message.
            let mut e = e.clone();
            e.req_raw =
                shown_message(Some(e.req_raw), e.orig_req.take(), req_original).unwrap_or_default();
            e.resp_raw = shown_message(e.resp_raw, e.orig_resp.take(), resp_original);
            e
        })
        .row_of(false)
    });
    let dock_w = 32.0;
    let side_w = if app.detail.dock_sel < 2 { 330.0 } else { 0.0 };
    // egui_extras strips give each region a hard size and clip rect, so a
    // wide message never pushes the Inspector off screen.
    let mut sb =
        egui_extras::StripBuilder::new(ui).size(egui_extras::Size::remainder().at_least(200.0));
    if side_w > 0.0 {
        sb = sb.size(egui_extras::Size::exact(side_w));
    }
    sb.size(egui_extras::Size::exact(dock_w))
        .horizontal(|mut strip| {
            strip.cell(|ui| {
                // Burp's default message layout here is request and response side
                // by side; stacked, each pane showed only four or five lines.
                let full = ui.available_height();
                egui_extras::StripBuilder::new(ui)
                    .size(egui_extras::Size::relative(0.5))
                    .size(egui_extras::Size::remainder())
                    .horizontal(|mut col| {
                        col.cell(|ui| {
                            let used = if has_orig_req {
                                original_switch(ui, "request", &mut app.detail.req_original)
                            } else {
                                0.0
                            };
                            crate::view_menu::pane(
                                menu.as_ref(),
                                ui,
                                "hist_req",
                                req.as_deref(),
                                &mut app.detail.req_pane,
                                false,
                                full - used,
                                has_response,
                            );
                        });
                        col.cell(|ui| {
                            let r = ui.max_rect();
                            ui.painter().vline(
                                r.left(),
                                r.y_range(),
                                egui::Stroke::new(1.0, theme::line()),
                            );
                            let mut used = if has_orig_resp {
                                original_switch(ui, "response", &mut app.detail.resp_original)
                            } else {
                                0.0
                            };
                            used += interim_line(ui, "hist_interim", interim.as_ref());
                            crate::view_menu::pane(
                                menu.as_ref(),
                                ui,
                                "hist_resp",
                                resp.as_deref(),
                                &mut app.detail.resp_pane,
                                true,
                                full - used,
                                has_response,
                            );
                        });
                    });
            });
            if side_w > 0.0 {
                strip.cell(|ui| {
                    let r = ui.max_rect();
                    ui.painter().rect_filled(r, 0.0, theme::chrome());
                    ui.painter().vline(
                        r.left(),
                        r.y_range(),
                        egui::Stroke::new(1.0, theme::line()),
                    );
                    if app.detail.dock_sel == 0 {
                        app.detail.insp.tls = (entry.as_ref().filter(|e| e.https))
                            .and_then(|e| crate::net::tls_seen::last(&app.shared, &e.host, e.port));
                        crate::msgpane::inspector(
                            ui,
                            "hist_insp",
                            req.as_deref(),
                            resp.as_deref(),
                            &mut app.detail.insp,
                        );
                    } else {
                        ui.horizontal(|ui| {
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new("Notes")
                                    .strong()
                                    .size(15.0)
                                    .color(theme::ink()),
                            );
                        });
                        if let Some(e) = &entry {
                            // In a team project: the user's own note, below
                            // those of the others (#1880).
                            let team = crate::team_ui::row_map(app);
                            let uuid = e.item_uuid.as_deref();
                            let mut note = if team.is_active() && uuid.is_some() {
                                team.show_others(ui, uuid);
                                team.my_note_of(uuid).to_string()
                            } else {
                                e.note.clone().unwrap_or_default()
                            };
                            if let Some(why) = team.blocked() {
                                ui.label(RichText::new(why).size(12.0).color(theme::bad()));
                            }
                            let w = ui.available_width() - 16.0;
                            if ui
                                .add_enabled(
                                    // A note is for a row, which an open
                                    // request gets when it is over.
                                    team.blocked().is_none() && !crate::net::is_open_row(e.id),
                                    egui::TextEdit::multiline(&mut note)
                                        .desired_width(w)
                                        .desired_rows(12),
                                )
                                .changed()
                            {
                                let text = if note.is_empty() { None } else { Some(note) };
                                let body = text.as_deref().unwrap_or("");
                                let handled = e
                                    .item_uuid
                                    .as_deref()
                                    .is_some_and(|uuid| crate::team_ui::add_note(app, uuid, body));
                                if !handled {
                                    app.shared.history.update(e.id, |h| h.note = text);
                                    // The table shows it in the next frame.
                                    // Its key is left alone: clearing it
                                    // rebuilt, filtered and sorted the whole
                                    // table for every key typed.
                                }
                            }
                        }
                    }
                });
            }
            strip.cell(|ui| {
                let r = ui.max_rect();
                ui.painter().rect_filled(r, 0.0, theme::chrome());
                ui.painter()
                    .vline(r.left(), r.y_range(), egui::Stroke::new(1.0, theme::line()));
                if let Some(i) = crate::msgpane::side_dock(ui, app.detail.dock_sel) {
                    app.detail.dock_sel = if app.detail.dock_sel == i { 2 } else { i };
                }
            });
        });
    let detail = &mut app.detail;
    let picked =
        (detail.req_pane.editor_picked.take()).or_else(|| detail.resp_pane.editor_picked.take());
    if let Some(editor) = picked {
        app.ext.follow.raise(&app.shared, ui.ctx(), editor);
    }
    if let Some(menu) = menu {
        menu.finish(app, ui.ctx());
    }
}

/// #942: the message a history pane shows: the original when it was picked
/// and one was kept, else the message as it went on (auto-modified).
pub(crate) fn shown_message<T>(
    modified: Option<T>,
    original: Option<T>,
    want_original: bool,
) -> Option<T> {
    match original {
        Some(o) if want_original => Some(o),
        _ => modified,
    }
}

/// #942: Burp's "Original" / "Auto-modified" switch above a history pane
/// whose message the proxy's rules or extensions changed. Returns the height
/// it took.
pub(crate) fn original_switch(ui: &mut Ui, what: &str, original: &mut bool) -> f32 {
    let top = ui.cursor().top();
    ui.horizontal(|ui| {
        ui.add_space(8.0);
        if ui
            .selectable_label(*original, format!("Original {what}"))
            .clicked()
        {
            *original = true;
        }
        if ui
            .selectable_label(!*original, format!("Auto-modified {what}"))
            .clicked()
        {
            *original = false;
        }
    });
    ui.cursor().top() - top
}

/// A line above a response that names the interim responses (100 Continue,
/// 103 Early Hints) that came before it and opens to their heads; nothing
/// when there were none. Returns the height it took.
pub(crate) fn interim_line(
    ui: &mut Ui,
    id: &str,
    heads: Option<&webprobe_core::body::Body>,
) -> f32 {
    let Some(heads) = heads else {
        return 0.0;
    };
    let top = ui.cursor().top();
    let title = format!("Interim responses: {}", crate::net::interim::summary(heads));
    egui::CollapsingHeader::new(RichText::new(title).size(12.5))
        .id_salt(id)
        .show(ui, |ui| {
            egui::ScrollArea::both()
                .id_salt((id, "heads"))
                .max_height(120.0)
                .show(ui, |ui| {
                    let text = String::from_utf8_lossy(heads);
                    ui.add(
                        egui::Label::new(RichText::new(text.trim_end()).monospace())
                            .selectable(true),
                    );
                });
        });
    ui.cursor().top() - top
}

pub(crate) fn scan_sev_color(sev: &str) -> egui::Color32 {
    if let Some(c) = theme::severity_override(sev) {
        return c;
    }
    match sev {
        "high" => c(theme::BAD),
        "medium" => c(theme::ORANGE),
        "low" => c(theme::METHOD_OTHER),
        _ => theme::ink_faint(),
    }
}

/// Burp's exact severity display names (build 52685, burp.Ze1r lines 12-22:
/// "High", "Medium", "Low", "Information", "False positive").
pub(crate) fn scan_sev_label(sev: &str) -> &'static str {
    match sev {
        "high" => "High",
        "medium" => "Medium",
        "low" => "Low",
        _ => "Information",
    }
}

pub(crate) fn scanner(app: &mut App, ui: &mut Ui) {
    scanner_of(app, ui, None)
}

/// The issue view, limited to the issues in `only` when given (a Dashboard
/// task shows its own findings).
/// The issues the view lists (`only` and the issue filter applied) and the
/// table's rows (the table's own filter and sort applied too). Rebuilt only
/// when an issue, a filter or the sort changed: cloning every issue (with its
/// advisory text) and sorting on every frame was a fixed cost per frame.
pub(super) fn issue_rows(
    app: &mut App,
    only: Option<&std::collections::HashSet<u64>>,
) -> (
    std::sync::Arc<Vec<scan::ScanIssue>>,
    std::sync::Arc<Vec<scan::ScanIssue>>,
) {
    // The list's revision stands for its contents: hashing every issue
    // here took the issues lock and walked the list on every frame.
    let key = crate::dash_view::IssueKey {
        revision: app.shared.issues.rev(),
        only: only.map(|ids| {
            let mut ids: Vec<u64> = ids.iter().copied().collect();
            ids.sort_unstable();
            ids
        }),
        issue_filter: app.detail.issue_filter.clone(),
        filter: app.dash.scan_table.filter.clone(),
        sort: (app.dash.scan_table.sort_col, app.dash.scan_table.sort_asc),
    };
    let origin_of = |i: &scan::ScanIssue| {
        let mut origins = app.detail.issue_origins.borrow_mut();
        origins.of(&app.shared, i)
    };
    let rows = app.dash.scan_rows.rows_for(key, || {
        let issues: Vec<scan::ScanIssue> = app
            .shared
            .issues
            .lock()
            .iter()
            .filter(|i| only.is_none_or(|ids| ids.contains(&i.id)))
            .filter(|i| app.detail.issue_filter.matches(i))
            .cloned()
            .collect();
        let mut rows = table::filter_rows(&issues, &app.dash.scan_table, |i| {
            format!("{} {} {} {}", i.sev, i.name, origin_of(i), i.path)
        });
        table::sort_rows(&mut rows, &app.dash.scan_table, |i, col| match col {
            0 => i.sev.clone(),
            1 => i.confidence.clone(),
            2 => i.name.clone(),
            3 => origin_of(i).to_string(),
            _ => i.path.clone(),
        });
        app.dash.scan_issues = std::sync::Arc::new(issues);
        rows
    });
    (std::sync::Arc::clone(&app.dash.scan_issues), rows)
}

/// What the scanner is, its speed, accuracy and requests at once.
fn scan_controls(app: &App, ui: &mut Ui) {
    ui.label(
        RichText::new("Scanner")
            .color(theme::ink())
            .size(14.0)
            .strong(),
    );
    ui.add_space(2.0);
    hint(
        ui,
        "Every proxied response is audited live (passive checks). Select a request in the history and press Run active scan to send light active probes (URL parameters, max 30).",
    );
    // Scan configuration: audit speed / accuracy (AuditDefaults.json keys
    // scan_speed / scan_accuracy; values from burp.Zsv7 and burp.Zgnf).
    ui.horizontal(|ui| {
        let mut speed = app.shared.scan_cfg.speed.load(Ordering::SeqCst);
        ui.label(RichText::new("Scan speed").size(12.0).color(theme::ink_dim()));
        egui::ComboBox::from_id_salt("scan_speed")
            .selected_text(["Fast", "Normal", "Thorough"][speed.min(2) as usize])
            .show_ui(ui, |ui| {
                for (i, l) in ["Fast", "Normal", "Thorough"].iter().enumerate() {
                    ui.selectable_value(&mut speed, i as u8, *l);
                }
            });
        app.shared.scan_cfg.speed.store(speed, Ordering::SeqCst);
        let mut acc = app.shared.scan_cfg.accuracy.load(Ordering::SeqCst);
        ui.label(RichText::new("Scan accuracy").size(12.0).color(theme::ink_dim()));
        let accs = ["Minimize false negatives", "Normal", "Minimize false positives"];
        egui::ComboBox::from_id_salt("scan_accuracy")
            .selected_text(accs[acc.min(2) as usize])
            .show_ui(ui, |ui| {
                for (i, l) in accs.iter().enumerate() {
                    ui.selectable_value(&mut acc, i as u8, *l);
                }
            });
        app.shared.scan_cfg.accuracy.store(acc, Ordering::SeqCst);
        // AR-05: Burp's resource pool "Maximum concurrent requests".
        let mut workers = app.shared.scan_cfg.concurrency();
        ui.label(RichText::new("Concurrent requests").size(12.0).color(theme::ink_dim()));
        if ui
            .add(egui::DragValue::new(&mut workers).range(1..=net::MAX_SCAN_CONCURRENCY))
            .on_hover_text("How many insertion points an active scan audits at once. 1 sends one request at a time, for targets that cannot take more.")
            .changed()
        {
            app.shared.scan_cfg.concurrency.store(workers, Ordering::SeqCst);
        }
        ui.add_space(16.0);
        crate::scan_config_ui::extra_checks(ui, &app.shared);
    });
    ui.add_space(2.0);
}

/// The scan of the request selected in the history, with its progress, and
/// the live audit's switch.
fn scan_one_controls(app: &mut App, ui: &mut Ui, busy: bool, done: usize, total: usize) {
    let btn = RichText::new(if busy {
        "scanning..."
    } else {
        "Run active scan on selected request"
    })
    .color(if busy {
        theme::ink_faint()
    } else {
        theme::accent()
    })
    .size(13.0);
    if !busy && ui.button(btn).clicked() {
        if let Some(id) = app.hist.sel {
            let e = app.shared.history.get(id);
            if let Some(e) = e {
                run_active_scan_on(app, &e);
            }
        } else {
            feedback::toast(
                feedback::Level::Warn,
                "Select a request in Proxy history first",
            );
        }
    }
    if total > 0 && feedback::progress(ui, done, total, busy) {
        app.shared.scan.run().stop.store(true, Ordering::SeqCst);
        feedback::toast(feedback::Level::Warn, "Active scan cancelled");
    }
    ui.separator();
    let mut on = app.shared.scan_cfg.enabled.load(Ordering::SeqCst);
    if ui
        .checkbox(&mut on, "live passive scan of proxied traffic")
        .changed()
    {
        app.shared.scan_cfg.enabled.store(on, Ordering::SeqCst);
        app.shared.log(if on {
            "Live passive scan: on"
        } else {
            "Live passive scan: off"
        });
    }
}

pub(crate) fn scanner_of(
    app: &mut App,
    ui: &mut Ui,
    only: Option<&std::collections::HashSet<u64>>,
) {
    // The controls are for the live audit and a scan of one request; a scan
    // task has its settings already.
    let controls = only.is_none() || !matches!(app.dash.task, crate::dash_view::DashCard::Task(_));
    if controls {
        scan_controls(app, ui);
    }

    {
        let records = app.shared.scan.dom_outcomes.lock();
        let incomplete: Vec<_> = records.iter().filter(|r| !r.complete).collect();
        if !incomplete.is_empty() {
            ui.collapsing(
                webprobe_core::util::plurals(format!(
                    "DOM: {} incomplete operation(s)",
                    incomplete.len()
                )),
                |ui| {
                    for r in incomplete {
                        ui.label(format!(
                            "{}: {} ({} proven hits retained; cancelled: {})",
                            r.url,
                            r.diagnostic,
                            r.proven_hits.len(),
                            r.cancelled
                        ));
                    }
                },
            );
        }
    }

    // D-07: "Report issues" (the rows shown) / "Report selected issues".
    let mut report_ids: Option<Vec<u64>> = None;
    let mut issue_action: Option<(u64, crate::issue_view::IssueAction)> = None;
    let mut report_all = false;
    let busy = app.shared.scan.is_busy();
    let (done, total) = (
        app.shared.scan.run().done.load(Ordering::SeqCst),
        app.shared.scan.run().total.load(Ordering::SeqCst),
    );
    ui.horizontal(|ui| {
        if controls {
            scan_one_controls(app, ui, busy, done, total);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // A task's view shows part of the list; clearing is for the
            // whole list, in the Scanner view.
            if only.is_none() {
                clear_issues_button(app, ui);
            }
            if ui
                .button("Report issues")
                .on_hover_text("Report the issues shown in the table as HTML or XML")
                .clicked()
            {
                report_all = true;
            }
            ui.label(
                RichText::new(format!(
                    "{} issues",
                    only.map_or_else(|| app.shared.issues.lock().len(), |ids| ids.len())
                ))
                .size(12.0)
                .color(theme::ink_faint()),
            );
        });
    });

    ui.add_space(4.0);
    app.detail.issue_filter.bar(ui);
    ui.add_space(4.0);
    let (issues, rows) = issue_rows(app, only);
    // With an issue selected the table keeps the upper part and the advisory
    // and evidence tabs get the rest, as in Burp's issue activity view.
    let table_h = if app.dash.scan_sel.is_some() {
        (ui.available_height() * 0.4).max(140.0)
    } else {
        ui.available_height() - 10.0
    };
    let columns = [
        // Wide enough for "False positive", the longest value shown here.
        table::Column::new("Severity", 96.0),
        table::Column::new("Confidence", 78.0),
        table::Column::new("Issue", 280.0),
        table::Column::new("Host", 180.0),
        table::Column::new("Path", 260.0),
    ];
    let mut selected = app.dash.scan_sel;
    let filter_default = app.detail.issue_filter.is_default();
    // #1703: "no matching entries" only when a filter hides issues.
    app.dash.scan_table.empty_message = Some(
        if issues.is_empty() && filter_default && app.dash.scan_table.filter.is_empty() {
            "No issues yet. Browse through the proxy or run a scan.".into()
        } else {
            "No issues match the filter.".into()
        },
    );
    if report_all {
        report_ids = Some(rows.iter().map(|i| i.id).collect());
    }
    let grouping = app.detail.issue_filter.grouping;
    if grouping != crate::issue_view::Grouping::None {
        let key = (crate::row_cache::Same(rows.clone()), grouping);
        let origin_of = |i: &scan::ScanIssue| {
            let mut origins = app.detail.issue_origins.borrow_mut();
            origins.of(&app.shared, i)
        };
        let groups = (app.dash.scan_groups).rows_for(key, || {
            crate::issue_view::group_issues(&rows, grouping, origin_of)
        });
        egui::ScrollArea::vertical()
            .id_salt("scan_issues_grouped")
            .max_height(table_h.max(140.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                issue_action = crate::issue_view::grouped_list(
                    ui,
                    &app.shared,
                    &groups,
                    grouping,
                    &mut selected,
                    origin_of,
                    |i| {
                        if i.false_positive {
                            ("False positive".to_string(), theme::ink_faint())
                        } else {
                            (scan_sev_label(&i.sev).to_string(), scan_sev_color(&i.sev))
                        }
                    },
                );
                if rows.is_empty() {
                    feedback::empty_state(
                        ui,
                        "No issues to group",
                        "Browse sites through the proxy, run an active scan, or widen the filter.",
                    );
                }
            });
    } else {
        table::keyboard_select(
            ui.ctx(),
            &rows[..],
            &mut selected,
            &mut app.dash.scan_table,
            10,
            |i| i.id,
        );
        egui::ScrollArea::vertical().max_height(table_h.max(140.0)).show(ui, |ui| {
        let row_h = theme::appearance().1.row_height();
        let view = app.dash.scan_table.clone();
        let mut origins = app.detail.issue_origins.borrow_mut();
        table::data_table(ui, "scan_issues", &columns, &rows, &mut app.dash.scan_table, row_h, |iss, ui| {
            if selected == Some(iss.id) {
                let rr = egui::Rect::from_min_size(ui.cursor().min, egui::vec2(ui.available_width(), row_h));
                ui.painter().rect_filled(rr, 0.0, theme::selection_bg());
            }
            let row = ui
                .horizontal(|ui| {
                    let sev_text = if iss.false_positive { "False positive" } else { scan_sev_label(&iss.sev) };
                    let sev_colour = if iss.false_positive { theme::ink_faint() } else { scan_sev_color(&iss.sev) };
                    let dim = Some(theme::ink_dim());
                    table::cells(ui, &columns, &view, row_h, &[
                        (0, sev_text.to_string(), Some(sev_colour)),
                        (1, iss.confidence.clone(), dim),
                        (2, iss.name.clone(), dim),
                        (3, origins.of(&app.shared, iss).to_string(), dim),
                        (4, iss.path.clone(), Some(theme::ink_faint())),
                    ]);
                })
                .response
                .interact(egui::Sense::click());
            if row.clicked() {
                selected = Some(iss.id);
            }
            row.context_menu(|ui| {
                if let Some(a) = crate::issue_view::issue_menu(ui, iss) {
                    issue_action = Some((iss.id, a));
                }
                crate::ext_menu::issue_submenu(ui, &app.shared, iss, "Scanner");
            ui.separator();
crate::table::copy_menu(ui);
});
        });
        if rows.is_empty() {
            if issues.is_empty() && filter_default {
                feedback::empty_state(ui, "No issues yet", "Browse sites through the proxy, or run an active scan on a request.");
            } else {
                feedback::empty_state(ui, "No issues match the filter", "Clear the filter box and tick every severity and confidence to see every issue.");
            }
        }
    });
    }
    app.dash.scan_sel = selected;
    if let Some((id, action)) = issue_action {
        if let Some(ids) = run_issue_action(app, ui.ctx(), id, &action) {
            report_ids = Some(ids);
        }
        if action == crate::issue_view::IssueAction::Delete && app.dash.scan_sel == Some(id) {
            app.dash.scan_sel = None;
        }
    }
    if let Some(ids) = report_ids.take() {
        app.eng.report.open_for(ids);
    }

    if let Some(id) = app.dash.scan_sel
        && let Some(issue) = issues.iter().find(|i| i.id == id).cloned()
    {
        ui.add_space(4.0);
        let label = if issue.false_positive {
            "False positive"
        } else {
            scan_sev_label(&issue.sev)
        };
        let colour = if issue.false_positive {
            theme::ink_faint()
        } else {
            scan_sev_color(&issue.sev)
        };
        if crate::issue_view::issue_detail(app, ui, &issue, label, colour)
            && let Some(it) = app.shared.issues.lock().iter_mut().find(|i| i.id == id)
        {
            it.false_positive = !it.false_positive;
        }
    }
}

/// The Scanner's **Clear issues** button: it asks first (#1700), and the
/// issues go only when the user confirms.
pub(crate) fn clear_issues_button(app: &mut App, ui: &mut Ui) {
    let id = egui::Id::unique("confirm_clear_issues");
    let n = app.shared.issues.lock().len();
    if ui
        .add_enabled(n > 0, egui::Button::new("Clear issues"))
        .clicked()
    {
        crate::confirm::open(ui.ctx(), id);
    }
    if crate::confirm::show(ui.ctx(), id, || {
        crate::confirm::Confirm::remove("Clear issues", n, "issue", "issues")
    }) {
        let removed = std::mem::take(&mut *app.shared.issues.lock());
        webprobe_core::ext_host::issues_removed(&app.shared, &removed);
    }
}

/// An issue's URL: the one it was reported with, or its path on the site it
/// was found on.
fn issue_url(app: &App, issue: &scan::ScanIssue) -> String {
    if let Some(url) = issue.base_url.as_ref().filter(|u| u.contains("://")) {
        return url.clone();
    }
    let mut origins = app.detail.issue_origins.borrow_mut();
    let origin = origins.of(&app.shared, issue);
    let scheme = if origin.contains("://") {
        ""
    } else {
        "http://"
    };
    format!("{scheme}{origin}{}", issue.path)
}

/// Apply an issue menu action (the Issues table's and the Audit log's row
/// menus); returns the issues to report for Report. Copy URL copies the
/// issue's URL, Delete also logs Burp's "Issue deleted" (#1336 item 5).
pub(crate) fn run_issue_action(
    app: &mut App,
    ctx: &egui::Context,
    id: u64,
    action: &crate::issue_view::IssueAction,
) -> Option<Vec<u64>> {
    if *action == crate::issue_view::IssueAction::CopyUrl {
        let issue = app
            .shared
            .issues
            .lock()
            .iter()
            .find(|i| i.id == id)
            .cloned();
        if let Some(i) = issue {
            ctx.copy_text(issue_url(app, &i));
        }
        return None;
    }
    if *action == crate::issue_view::IssueAction::Delete {
        crate::undo::delete_issues(app, |i| i.id == id);
        return None;
    }
    crate::issue_view::apply_issue_action(&mut app.shared.issues.lock(), id, action)
}

#[cfg(test)]
mod issue_url_tests {
    use super::*;

    /// Copy URL names the site also when no request had the issue's path.
    #[test]
    fn an_issues_url_has_its_protocol_and_port() {
        let app = App::new(net::Shared::in_memory());
        app.shared.history.push(net::HistEntry {
            id: 1,
            host: "h.test".into(),
            port: 9001,
            path: "/".into(),
            ..Default::default()
        });
        let request = b"GET /a HTTP/1.1\r\nHost: h.test:9001\r\n\r\n";
        let issue = |id: u64, host: &str| scan::ScanIssue {
            id,
            host: host.into(),
            path: "/a".into(),
            ..Default::default()
        };
        let found = scan::ScanIssue {
            evidence: vec![scan::ScanEvidence::new(request, None)],
            ..issue(1, "h.test")
        };
        assert_eq!(issue_url(&app, &found), "http://h.test:9001/a");
        assert_eq!(
            issue_url(&app, &issue(2, "gone.test")),
            "http://gone.test/a"
        );
        let reported = scan::ScanIssue {
            base_url: Some("https://e.test:444/x?y=1".into()),
            ..issue(3, "e.test")
        };
        assert_eq!(issue_url(&app, &reported), "https://e.test:444/x?y=1");
    }
}

#[cfg(test)]
mod original_view_tests {
    use super::shown_message;

    /// #942: the pane shows the auto-modified message unless the original was
    /// picked and one was kept.
    #[test]
    fn the_original_is_shown_only_when_picked_and_kept() {
        assert_eq!(shown_message(Some("mod"), Some("orig"), true), Some("orig"));
        assert_eq!(shown_message(Some("mod"), Some("orig"), false), Some("mod"));
        assert_eq!(shown_message(Some("mod"), None, true), Some("mod"));
        assert_eq!(shown_message::<&str>(None, None, false), None);
    }

    /// #942 review: Original picked for one item does not carry over to the
    /// next; the same item keeps it.
    #[test]
    fn the_original_switch_resets_for_another_item() {
        let mut d = crate::detail_view::DetailView::default();
        d.follow_original_selection(Some(1));
        d.req_original = true;
        d.resp_original = true;
        d.follow_original_selection(Some(1));
        assert!(d.req_original && d.resp_original);
        d.follow_original_selection(Some(2));
        assert!(!d.req_original && !d.resp_original);
    }
}
