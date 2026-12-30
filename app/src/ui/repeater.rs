// Split from ui.rs (L5, issue #35). Item bodies unchanged; visibility
// promoted to pub(crate) where siblings across the split need access.

use super::*;
use crate::dialog::WindowExt as _;
use crate::view_menu::ViewMenu;

/// Where the response a tab shows came from: the request that was sent for
/// it, which the editor's text and target may have moved on from.
fn response_source(tab: &net::RepTab) -> Option<crate::render_tab::Source> {
    // Just sent, for all the tab knows: the newest recorded files fit it.
    // The request line is all that is read of the request, on every frame.
    let from = |https, host: &str, port, request: &str| {
        let path = request.split_whitespace().nth(1).unwrap_or("/");
        crate::render_tab::Source {
            url: crate::render_tab::url_of(https, host, port, path),
            at: None,
        }
    };
    if let Some(Some(source)) = tab.response_sources.get(tab.hist_pos) {
        let to = &source.service;
        return Some(from(to.secure, &to.host, to.port, &source.request));
    }
    let sent = tab.history.get(tab.hist_pos)?;
    Some(from(tab.https, &tab.host, tab.port, &sent.request))
}

/// The entry of the tab's history that has the response on screen. One that
/// streams in, or whose send was cancelled half way, is not in the history: it
/// answers what the editor sent, and the entry shown before it has another
/// response.
fn entry_of(tab: &net::RepTab, response: &net::TabResponse) -> Option<usize> {
    // A tab of a project just opened is past its last entry, and shows it.
    let at = tab.hist_pos.min(tab.history.len().checked_sub(1)?);
    let same = tab.history[at].response.as_ref()?.len() == response.len();
    same.then_some(at)
}

/// #2093: the "Compare" button of the response pane, with the tab's other
/// responses.
fn offer_compare(app: &mut App, response: &net::TabResponse) {
    use crate::response_diff::{Asked, MAX_OTHERS, others};
    let reps = app.shared.repeaters.lock();
    let Some(tab) = reps.get(app.repeater.sel.min(reps.len().saturating_sub(1))) else {
        return;
    };
    let own = entry_of(tab, response);
    app.repeater.resp_pane.diff.offer(
        || {
            let (version, sent) = (response.identity(), tab.history.len());
            format!("{}|{own:?}|{sent}|{version:?}", tab.id)
        },
        |with| {
            let have: Vec<bool> = tab.history.iter().map(|e| e.response.is_some()).collect();
            let mut at = others(with, &have, own);
            let left_out = at.len().saturating_sub(MAX_OTHERS);
            at.truncate(MAX_OTHERS);
            let kept = at.iter().filter_map(|n| tab.history[*n].response.clone());
            Asked {
                others: kept.collect(),
                left_out,
            }
        },
    );
}

/// #2101: the "Reflections" button of the response pane, for the exchange on
/// screen and the text selected in the request.
fn offer_reflections(app: &mut App, response: &net::TabResponse) {
    let reps = app.shared.repeaters.lock();
    let Some(tab) = reps.get(app.repeater.sel.min(reps.len().saturating_sub(1))) else {
        return;
    };
    let sent = entry_of(tab, response).map(|at| &tab.history[at]);
    let request = sent.map_or(&tab.request, |sent| &sent.request);
    let wire = sent
        .and_then(|_| tab.response_sources.get(tab.hist_pos)?.as_ref())
        .map(|source| &source.request);
    let sel = app.repeater.req_pane.sel;
    app.repeater.resp_pane.reflections.offer(
        || {
            let print = |text: &String| crate::msgpane::fingerprint(text.as_bytes());
            let read = (print(request), wire.map(print));
            let version = response.identity();
            // The selection is in the text of the editor.
            let selected = crate::repeater_ops::selected_text(&tab.request, sel);
            format!(
                "{}|{}|{version:?}|{read:?}|{selected:?}",
                tab.id, tab.hist_pos
            )
        },
        || crate::reflections_ui::Asked {
            request: request.clone(),
            wire: wire.cloned(),
            selected: crate::repeater_ops::selected_text(&tab.request, sel),
            response: response.clone(),
            read: |bytes| crate::msgpane::display_text(bytes).into_owned(),
        },
    );
}

pub(crate) fn repeater(app: &mut App, ui: &mut Ui) {
    // Burp's Repeater: a strip of numbered tabs (close cross, "+"), a toolbar
    // (orange Send, settings, Cancel, history arrows ... Target on the
    // right), then Request | Response | Inspector with the vertical dock, and
    // a status line at the bottom (live 52685 reference). E-04: the tab
    // strip (rename, close, duplicate, reorder) lives in repeater_ops.
    crate::repeater_ops::tab_strip(app, ui);
    crate::repeater_groups::dialog(app, ui.ctx());
    crate::repeater_groups::tick(app);
    ui.add_space(4.0);
    // A WebSocket Repeater tab has its own view.
    let ws_session = {
        let reps = app.shared.repeaters.lock();
        reps.get(app.repeater.sel.min(reps.len().saturating_sub(1)))
            .and_then(|r| r.ws)
    };
    if let Some(id) = ws_session {
        crate::repeater_ops::ws_repeater_view(app, ui, id);
        return;
    }
    // A new project has no tab (and the last one can be closed): show how to
    // get one instead of indexing an empty list.
    if app.shared.repeaters.lock().is_empty() {
        ui.add_space(24.0);
        ui.vertical_centered(|ui| {
            ui.label(
                RichText::new("No Repeater tabs")
                    .strong()
                    .size(15.0)
                    .color(theme::ink()),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Click + to open one, or send a request here from Proxy history (Ctrl+R).",
                )
                .color(theme::ink_faint()),
            );
        });
        return;
    }

    let (tab_now, target, result_line, https) = {
        let reps = app.shared.repeaters.lock();
        let i = app.repeater.sel.min(reps.len().saturating_sub(1));
        let r = &reps[i];
        (r.id, target_label(r), r.result_line.clone(), r.https)
    };
    // #1871: this tab's own request; the other tabs do not wait for it.
    let busy = app.shared.rep.is_sending(tab_now);
    ui.horizontal(|ui| {
        ui.set_height(28.0);
        // #971: the Send button follows the mode chosen on its caret menu;
        // the group modes apply while the tab is in a group.
        let tab_id = {
            let reps = app.shared.repeaters.lock();
            reps.get(app.repeater.sel.min(reps.len().saturating_sub(1)))
                .map(|r| r.id)
        };
        let group = tab_id.and_then(|t| {
            webprobe_core::send_group::group_of(&app.repeater.groups.groups, t).map(|g| g.id)
        });
        let mode = app.rops.send_mode;
        let can_send = !busy
            && !crate::repeater_groups::sends_tab(app, tab_now)
            && match (mode.effective(group.is_some()), group) {
                (crate::repeater_ops::SendMode::Group(_), Some(gid)) => {
                    !crate::repeater_groups::is_sending(app)
                        && !crate::repeater_groups::member_is_sending(app, gid)
                }
                _ => true,
            };
        let send = egui::Button::new(
            RichText::new(mode.button_label(group.is_some()))
                .strong()
                .color(egui::Color32::WHITE),
        )
        .fill(theme::accent_strong())
        .min_size(egui::vec2(64.0, 24.0));
        if ui
            .add_enabled(can_send, send)
            .on_hover_text("Send (Ctrl+Space)")
            .clicked()
        {
            match (mode.effective(group.is_some()), group) {
                (crate::repeater_ops::SendMode::Group(m), Some(gid)) => {
                    crate::repeater_groups::send(app, gid, m)
                }
                _ => repeater_send(app),
            }
        }
        ui.menu_button(RichText::new("\u{25be}").size(13.0), |ui| {
            for m in crate::repeater_ops::SendMode::ALL {
                let enabled = m == crate::repeater_ops::SendMode::Tab || group.is_some();
                // The text font has no check mark; the icon font has.
                let label = if app.rops.send_mode == m {
                    format!("{} {}", theme::icon::CHECK, m.menu_label())
                } else {
                    format!("     {}", m.menu_label())
                };
                if ui.add_enabled(enabled, egui::Button::new(label)).clicked() {
                    app.rops.send_mode = m;
                    ui.close();
                }
            }
        })
        .response
        .on_hover_text("Send mode");
        let own_settings = app.rops.tab_options.contains_key(&tab_now);
        let gear = RichText::new(theme::icon::GEAR).size(15.0);
        let gear = if own_settings {
            gear.color(theme::accent_strong())
        } else {
            gear
        };
        egui::menu::MenuButton::new(gear)
            .config(
                egui::menu::MenuConfig::new()
                    .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside),
            )
            .ui(ui, |ui| {
                crate::repeater_tab_options::menu(ui, app, tab_now);
                ui.separator();
                ui.label("For all tabs:");
                let tool = webprobe_core::conversion_tags::TagTool::Repeater;
                crate::conversion_tags_ui::switch(app, ui, tool);
            })
            .0
            .on_hover_text(if own_settings {
                "Repeater settings for this tab: it has its own"
            } else {
                "Repeater settings for this tab"
            });
        let group_busy = crate::repeater_groups::is_sending(app);
        if ui
            .add_enabled(
                busy || group_busy,
                egui::Button::new("Cancel").min_size(egui::vec2(64.0, 24.0)),
            )
            .clicked()
        {
            if busy {
                cancel_repeater_send(&app.shared, tab_now);
            } else {
                crate::repeater_groups::cancel(app);
            }
        }
        // E-02: Burp's "Follow redirection" button, shown for a 3xx response.
        if crate::repeater_ops::can_follow(app)
            && ui
                .add_enabled(
                    !busy,
                    egui::Button::new("Follow redirection").min_size(egui::vec2(64.0, 24.0)),
                )
                .on_hover_text("Follow the redirection in the current response")
                .clicked()
            && crate::repeater_ops::load_redirect(app)
        {
            repeater_send(app);
        }
        // Burp's per-tab request history.
        let (pos, len) = {
            let reps = app.shared.repeaters.lock();
            let i = app.repeater.sel.min(reps.len().saturating_sub(1));
            (reps[i].hist_pos, reps[i].history.len())
        };
        let back = ui
            .add_enabled(!busy && pos > 0 && len > 0, egui::Button::new("<"))
            .on_hover_text("Previous request");
        let fwd = ui
            .add_enabled(!busy && pos + 1 < len, egui::Button::new(">"))
            .on_hover_text("Next request");
        if back.clicked() || fwd.clicked() {
            let (tab_id, req, body) = {
                let mut reps = app.shared.repeaters.lock();
                let i = app.repeater.sel.min(reps.len().saturating_sub(1));
                let r = &mut reps[i];
                r.hist_pos = if back.clicked() {
                    r.hist_pos - 1
                } else {
                    r.hist_pos + 1
                };
                let e = r.history[r.hist_pos].clone();
                r.request = e.request.clone();
                r.response = e.response.as_ref().map(|b| b.to_vec().into());
                r.result_line = e.status.clone();
                (r.id, r.request.clone(), e.request_body.clone())
            };
            // AR-09: the selected entry's own bytes become this tab's, so
            // Send and the Hex view replay them even when another entry
            // with the same lossy text holds different bytes.
            match body {
                Some(b) => {
                    app.repeater.bodies.insert(tab_id, b);
                }
                None => {
                    app.repeater.bodies.remove(&tab_id);
                }
            }
            app.repeater.sync_body(tab_id, &req);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add_space(6.0);
            let _ = ui
                .add(
                    egui::Button::new(RichText::new(theme::icon::QUESTION).size(15.0)).frame(false),
                )
                .on_hover_text("Help");
            let edit = ui
                .add(
                    egui::Button::new(RichText::new(theme::icon::PENCIL_SIMPLE).size(15.0))
                        .frame(false),
                )
                .on_hover_text("Configure target details");
            if edit.clicked() {
                open_target_dialog(app, false);
            }
            ui.label(
                RichText::new(format!("Target: {target}"))
                    .strong()
                    .size(12.5)
                    .color(theme::ink()),
            );
        });
    });
    target_dialog(app, ui.ctx());
    let _ = https;
    let r = ui.cursor();
    ui.painter().hline(
        ui.max_rect().x_range(),
        r.top(),
        egui::Stroke::new(1.0, theme::line()),
    );

    let (resp, shown) = {
        let reps = app.shared.repeaters.lock();
        let i = app.repeater.sel.min(reps.len().saturating_sub(1));
        (reps[i].response.clone(), (reps[i].id, reps[i].hist_pos))
    };
    // A streaming response shows in the tab before its request is in the
    // tab's history: until then the heads are the request before's.
    let interim = (!busy)
        .then(|| net::interim::of_sent(&app.shared, shown.0, shown.1))
        .flatten();
    let status_h = 26.0;
    let body_h = (ui.available_height() - status_h).max(120.0);
    let dock_w = 32.0;
    // #1205: Repeater's rail adds Custom actions, kept as dock value 3 (2 is
    // "collapsed" for every rail).
    let side_w = if app.detail.dock_sel < 2 || app.detail.dock_sel == 3 {
        330.0
    } else {
        0.0
    };
    let mut rep_action: Option<crate::repeater_ops::RepAction> = None;
    // Request | response divider: draggable (Burp's split pane), kept in
    // the project layout as a fraction of the two panes' width.
    let panes_w = (ui.available_width() - side_w - dock_w).max(400.0);
    let req_w = (panes_w * app.repeater.split).clamp(200.0, panes_w - 200.0);
    let panes_top = ui.cursor().min;
    ui.allocate_ui(egui::vec2(ui.available_width(), body_h), |ui| {
        let mut sb = egui_extras::StripBuilder::new(ui)
            .size(egui_extras::Size::exact(req_w))
            .size(egui_extras::Size::remainder().at_least(200.0));
        if side_w > 0.0 {
            sb = sb.size(egui_extras::Size::exact(side_w));
        }
        sb.size(egui_extras::Size::exact(dock_w))
            .horizontal(|mut strip| {
                strip.cell(|ui| {
                    // E-06 "Paste URL as request" lands here before the editor
                    // could take the paste.
                    crate::repeater_ops::poll_paste_url(app, ui);
                    let i = app
                        .repeater
                        .sel
                        .min(app.shared.repeaters.lock().len().saturating_sub(1));
                    let (tab_id, mut text, has_resp) = {
                        let reps = app.shared.repeaters.lock();
                        (
                            reps[i].id,
                            reps[i].request.clone(),
                            reps[i].response.is_some(),
                        )
                    };
                    // AR-09: the Hex tab and Send use this tab's own bytes.
                    app.repeater.sync_body(tab_id, &text);
                    app.repeater.req_pane.live_url_encode = app.rops.url_encode_live;
                    // E-03: Burp's request-editor context menu.
                    let rops = &mut app.rops;
                    let ext_shared = app.shared.clone();
                    let rep_service = {
                        let reps = app.shared.repeaters.lock();
                        webprobe_core::ext_host::HttpService::new(
                            &reps[i].host,
                            reps[i].port,
                            reps[i].https,
                        )
                    };
                    // Requests extension actions/editors gave back for this tab
                    // (they run off the UI thread and arrive on a later frame).
                    let ext_target = format!("Repeater:{}", app.shared.repeaters.lock()[i].id);
                    // The extensions' message editors have the message shown,
                    // with its response once that is complete (#1769).
                    let whole = resp.as_ref().filter(|_| !busy);
                    let ext_edit = crate::ext_menu::take_edit(&ext_target).or_else(|| {
                        let shown = crate::ext_follow::Shown {
                            tool: "Repeater",
                            target: ext_target.clone(),
                            version: whole.map_or((0, 0), net::TabResponse::identity),
                            text: Some(&text),
                        };
                        app.ext.follow.show(&ext_shared, ui.ctx(), shown, || {
                            let request = crate::ext_follow::request_of(&text);
                            let (response, service) = (whole.cloned(), rep_service.clone());
                            move |_: &net::Shared| {
                                let more = response.as_ref().map_or(0, |r| r.len());
                                crate::ext_follow::fits(request.len(), more).then(|| {
                                    webprobe_core::ext_host::MenuMessage {
                                        request,
                                        response: response.map(|r| r.to_vec()),
                                        service,
                                        ..Default::default()
                                    }
                                })
                            }
                        })
                    });
                    app.repeater.req_pane.editors = app.ext.follow.editors(false);
                    // Extension hotkeys of the message editor, while its text
                    // has the keyboard (as of the last frame). Asked before
                    // the editor is drawn, so a hotkey is not also typed
                    // into it (Ctrl+U deletes to the start of the line).
                    // The selection is located as for the menu: by its
                    // first occurrence in the request.
                    if app.repeater.req_pane.focused {
                        let current = &text;
                        let sel = app.repeater.req_pane.sel.and_then(|(a, b)| {
                            (a < b).then(|| current.chars().skip(a).take(b - a).collect::<String>())
                        });
                        crate::ext_menu::hotkeys(
                            ui,
                            &ext_shared,
                            "HTTP_MESSAGE_EDITOR",
                            Some(&ext_target),
                            || {
                                let crlf = |s: &str| s.replace("\r\n", "\n").replace('\n', "\r\n");
                                let raw = crlf(current);
                                let (start, end) = sel
                                    .as_deref()
                                    .map(crlf)
                                    .and_then(|s| raw.find(&s).map(|a| (a, a + s.len())))
                                    .unwrap_or((0, 0));
                                Some(webprobe_core::ext_host::MenuContext {
                                    tool: "Repeater".into(),
                                    invocation: "MESSAGE_EDITOR_REQUEST".into(),
                                    messages: vec![webprobe_core::ext_host::MenuMessage {
                                        request: raw.into_bytes(),
                                        response: None,
                                        service: rep_service.clone(),
                                        ..Default::default()
                                    }],
                                    editor: Some(("REQUEST".into(), start, end, start)),
                                    ..Default::default()
                                })
                            },
                        );
                    }
                    let mut menu = |ui: &mut Ui, sel: Option<String>| {
                        if let Some(a) = crate::repeater_ops::request_menu(
                            ui,
                            rops,
                            sel.is_some(),
                            sel.as_deref(),
                            has_resp,
                            !webprobe_core::tool_settings::get(&ext_shared).collaborator_off,
                        ) {
                            rep_action = Some(a);
                        }
                        // Montoya extensions' items, with the editor's selection
                        // (located by its first occurrence in the request).
                        let raw = ext_shared.repeaters.lock()[i]
                            .request
                            .replace("\r\n", "\n")
                            .replace('\n', "\r\n")
                            .into_bytes();
                        let at = sel.as_deref().and_then(|s| {
                            String::from_utf8_lossy(&raw)
                                .find(&s.replace("\r\n", "\n").replace('\n', "\r\n"))
                                .map(|a| (a, a + s.len()))
                        });
                        let (start, end) = at.unwrap_or((0, 0));
                        let ctx = webprobe_core::ext_host::MenuContext {
                            tool: "Repeater".into(),
                            invocation: "MESSAGE_EDITOR_REQUEST".into(),
                            messages: vec![webprobe_core::ext_host::MenuMessage {
                                request: raw,
                                response: None,
                                service: rep_service.clone(),
                                ..Default::default()
                            }],
                            editor: Some(("REQUEST".into(), start, end, start)),
                            ..Default::default()
                        };
                        crate::ext_menu::submenu(ui, &ext_shared, &ctx, Some(&ext_target));
                        crate::ext_menu::editor_items(
                            ui,
                            &ext_shared,
                            &ctx.messages[0],
                            "Repeater",
                        );
                    };
                    if crate::msgpane::editable_pane_ex(
                        ui,
                        "rep_req",
                        "Request",
                        &mut text,
                        &mut app.repeater.req_pane,
                        body_h,
                        Some(&mut menu),
                    ) {
                        app.repeater.capture_body(tab_id, &text);
                        app.shared.repeaters.lock()[i].request = text;
                    }
                    if let Some(editor) = app.repeater.req_pane.editor_picked.take() {
                        app.ext.follow.raise(&app.shared, ui.ctx(), editor);
                    }
                    // An extension action that set the editor's request; a
                    // binary body it gave is kept as bytes (AR-09).
                    if let Some(raw) = ext_edit {
                        let text = String::from_utf8_lossy(&raw).into_owned();
                        util::remember_binary_body(&raw);
                        app.repeater.capture_body(tab_id, &text);
                        app.shared.repeaters.lock()[i].request = text;
                    }
                });
                strip.cell(|ui| {
                    let r = ui.max_rect();
                    ui.painter().vline(
                        r.left(),
                        r.y_range(),
                        egui::Stroke::new(1.0, theme::line()),
                    );
                    let used = interim_line(ui, "rep_interim", interim.as_ref());
                    app.repeater.resp_pane.stable = resp.as_ref().map(net::TabResponse::identity);
                    let shared = &app.shared;
                    let sel = app.repeater.sel;
                    app.repeater.resp_pane.for_page(|| {
                        let reps = shared.repeaters.lock();
                        let r = reps.get(sel.min(reps.len().saturating_sub(1)))?;
                        response_source(r)
                    });
                    if let Some(response) = &resp {
                        offer_reflections(app, response);
                        if busy {
                            app.repeater.resp_pane.diff.offer_later();
                        } else {
                            offer_compare(app, response);
                        }
                    }
                    app.repeater.resp_pane.editors = app.ext.follow.editors(true);
                    // The exchange is copied only while a menu may be open.
                    let asked = crate::dialog::popup_open(ui.ctx())
                        || ui.input(|i| i.pointer.secondary_clicked());
                    let entry = (asked.then(|| crate::repeater_ops::answered_entry(app))).flatten();
                    let menu = entry.as_ref().map(|e| ViewMenu::new(app, "Repeater", || e.clone()));
                    crate::view_menu::pane(menu.as_ref(), ui, "rep_resp", resp.as_deref(), &mut app.repeater.resp_pane, true, body_h - used, true);
                    if let Some(menu) = menu {
                        menu.finish(app, ui.ctx());
                    }
                    if let Some(editor) = app.repeater.resp_pane.editor_picked.take() {
                        app.ext.follow.raise(&app.shared, ui.ctx(), editor);
                    }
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
                        if app.detail.dock_sel == 3 {
                            ui.add_space(6.0);
                            egui::Frame::NONE
                                .inner_margin(egui::Margin::symmetric(8, 0))
                                .show(ui, |ui| {
                                    use crate::custom_actions::{self, Intent};
                                    let has_message = crate::repeater_ops::has_message(app);
                                    let actions = app.bambdas.custom_actions();
                                    let state = &mut app.rops.actions;
                                    let asked =
                                        custom_actions::panel(ui, state, &actions, has_message);
                                    match asked {
                                        Some(Intent::Run(n)) => {
                                            let script = actions[n].clone();
                                            match crate::repeater_ops::tab_exchange(app) {
                                                Some(e) => app.rops.actions.start(&script, e),
                                                None => feedback::toast(
                                                    feedback::Level::Warn,
                                                    "The Repeater tab has no request to run the action on",
                                                ),
                                            }
                                        }
                                        Some(Intent::NewAction) => {
                                            app.bambdas.new_action();
                                            app.tab = crate::ui::Tab::Extensions;
                                            app.ext.sub = 4;
                                        }
                                        Some(Intent::Reload) => {
                                            app.bambdas.refresh();
                                        }
                                        None => {}
                                    }
                                });
                            return;
                        }
                        let req = {
                            let reps = app.shared.repeaters.lock();
                            let i = app.repeater.sel.min(reps.len().saturating_sub(1));
                            let r = &reps[i];
                            app.detail.insp.tls = (r.https)
                                .then(|| crate::net::tls_seen::last(&app.shared, &r.host, r.port))
                                .flatten();
                            r.request.clone()
                        };
                        let reqb = (!req.trim().is_empty()).then(|| req.into_bytes());
                        if let Some(new) = crate::msgpane::inspector_ex(
                            ui,
                            "rep_insp",
                            reqb.as_deref(),
                            resp.as_deref(),
                            &mut app.detail.insp,
                            true,
                        ) {
                            let mut reps = app.shared.repeaters.lock();
                            let i = app.repeater.sel.min(reps.len().saturating_sub(1));
                            reps[i].request = String::from_utf8_lossy(&new).into_owned();
                        }
                    });
                }
                strip.cell(|ui| {
                    let r = ui.max_rect();
                    ui.painter().rect_filled(r, 0.0, theme::chrome());
                    ui.painter().vline(
                        r.left(),
                        r.y_range(),
                        egui::Stroke::new(1.0, theme::line()),
                    );
                    let active = match app.detail.dock_sel {
                        3 => 2,
                        2 => usize::MAX,
                        v => v,
                    };
                    if let Some(i) = crate::msgpane::side_dock_of(
                        ui,
                        &["Inspector", "Notes", "Custom actions"],
                        active,
                    ) {
                        let v = if i == 2 { 3 } else { i };
                        app.detail.dock_sel = if app.detail.dock_sel == v { 2 } else { v };
                    }
                });
            });
    });
    crate::widgets::vsplit_handle(
        ui,
        "rep_split",
        panes_top.x + req_w,
        panes_top.y..=panes_top.y + body_h,
        &mut app.repeater.split,
        panes_w,
    );
    if let Some(action) = rep_action {
        let ctx = ui.ctx().clone();
        run_repeater_action(app, &ctx, action);
    }
    let r = ui.cursor();
    ui.painter().hline(
        ui.max_rect().x_range(),
        r.top(),
        egui::Stroke::new(1.0, theme::line()),
    );
    ui.horizontal(|ui| {
        ui.add_space(4.0);
        let line = if busy {
            "Waiting for response...".to_string()
        } else if result_line.is_empty() {
            "Ready".to_string()
        } else {
            result_line
        };
        let (left, right) = line.split_once('\t').unwrap_or((line.as_str(), ""));
        ui.label(RichText::new(left).size(12.0).color(theme::ink_dim()));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add_space(8.0);
            ui.label(RichText::new(right).size(12.0).color(theme::ink_dim()));
        });
    });
}

/// The toolbar's "Target: ..." for a tab: its target, or "Not specified".
/// Never the Host header (#972).
pub(crate) fn target_label(r: &net::RepTab) -> String {
    if r.host.trim().is_empty() {
        return "Not specified".to_string();
    }
    let scheme = if r.https { "https" } else { "http" };
    let default = if r.https { 443 } else { 80 };
    if r.port == default {
        format!("{scheme}://{}", r.host)
    } else {
        format!("{scheme}://{}:{}", r.host, r.port)
    }
}

/// Open "Configure target details" for the selected tab; `send_after`
/// when Send opened it.
pub(crate) fn open_target_dialog(app: &mut App, send_after: bool) {
    let i = app
        .repeater
        .sel
        .min(app.shared.repeaters.lock().len().saturating_sub(1));
    open_target_dialog_at(app, i, send_after);
}

/// "Configure target details" for the tab at index `i`.
fn open_target_dialog_at(app: &mut App, i: usize, send_after: bool) {
    let reps = app.shared.repeaters.lock();
    let Some(r) = reps.get(i) else {
        return;
    };
    let draft = crate::tool_state::TargetDraft::for_tab(r, app.repeater.sni.get(&r.id), send_after);
    drop(reps);
    app.repeater.target_dialog = Some(draft);
}

/// OK in "Configure target details": the tab's target and SNI override
/// become the dialog's. Returns whether the dialog was opened by Send (so
/// the request goes now), or what is wrong with the fields.
pub(crate) fn apply_target_dialog(app: &mut App) -> Result<bool, &'static str> {
    let Some(draft) = app.repeater.target_dialog.clone() else {
        return Ok(false);
    };
    let (host, port, https, sni) = draft.target()?;
    {
        let mut reps = app.shared.repeaters.lock();
        let Some(r) = reps.iter_mut().find(|r| r.id == draft.tab) else {
            drop(reps);
            app.repeater.target_dialog = None;
            return Ok(false);
        };
        r.host = host;
        r.port = port;
        r.https = https;
    }
    match sni {
        Some(name) => {
            app.repeater.sni.insert(draft.tab, name);
        }
        None => {
            app.repeater.sni.remove(&draft.tab);
        }
    }
    app.repeater.target_dialog = None;
    Ok(draft.send_after)
}

/// The "Configure target details" window: Host, Port, Use HTTPS and
/// Override SNI; OK sets the target (and sends, when Send opened it),
/// Cancel changes and sends nothing.
fn target_dialog(app: &mut App, ctx: &egui::Context) {
    let Some(mut draft) = app.repeater.target_dialog.take() else {
        return;
    };
    let mut open = true;
    let mut ok = false;
    let mut cancel = false;
    let problem = draft.target().err();
    crate::dialog::window("Configure target details")
        .resizable(false)
        .show_dialog(ctx, &mut open, |ui| {
            ui.label(
                RichText::new(
                    "Specify the details of the server to which the request will be sent.",
                )
                .size(12.5)
                .color(theme::ink_dim()),
            );
            egui::Grid::new("rep_target").num_columns(2).show(ui, |ui| {
                ui.label("Host:");
                ui.text_edit_singleline(&mut draft.host);
                ui.end_row();
                ui.label("Port:");
                ui.text_edit_singleline(&mut draft.port);
                ui.end_row();
                ui.label("");
                if ui.checkbox(&mut draft.https, "Use HTTPS").changed()
                    && let Ok(p) = draft.port.trim().parse::<u16>()
                    && (p == 80 || p == 443)
                {
                    draft.port = if draft.https { "443" } else { "80" }.to_string();
                }
                ui.end_row();
                ui.label("");
                ui.add_enabled(
                    draft.https,
                    egui::Checkbox::new(&mut draft.sni_on, "Override SNI"),
                );
                ui.end_row();
                if draft.https && draft.sni_on {
                    ui.label("SNI:");
                    ui.text_edit_singleline(&mut draft.sni);
                    ui.end_row();
                }
            });
            if let Some(p) = problem {
                ui.label(RichText::new(p).size(12.0).color(crate::theme::bad()));
            }
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(problem.is_none(), egui::Button::new("OK"))
                    .clicked()
                {
                    ok = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
    if !draft.https {
        draft.sni_on = false;
    }
    if cancel || !open {
        return;
    }
    app.repeater.target_dialog = Some(draft);
    if ok {
        let _ = confirm_target_dialog(app);
    }
}

/// OK in "Configure target details": set the target, and when Send opened
/// the dialog, send that tab (not whichever is selected now). Returns
/// whether it sent.
pub(crate) fn confirm_target_dialog(app: &mut App) -> Result<bool, &'static str> {
    let Some(tab) = app.repeater.target_dialog.as_ref().map(|d| d.tab) else {
        return Ok(false);
    };
    let send = apply_target_dialog(app)?;
    if send {
        repeater_send_tab(app, tab);
    }
    Ok(send)
}

/// Run an entry of the request menu, whether it was chosen in the editor's
/// context menu or in Repeater > Action.
pub(crate) fn run_repeater_action(
    app: &mut App,
    ctx: &egui::Context,
    action: crate::repeater_ops::RepAction,
) {
    use crate::repeater_ops::{RepAction, request_url, tab_entry};
    match action {
        RepAction::ActiveScan => {
            if let Some(e) = tab_entry(app) {
                run_active_scan_on(app, &e);
            }
        }
        RepAction::ToIntruder => repeater_tab_to_intruder(app),
        RepAction::ToRepeater => repeater_tab_to_new_tab(app),
        RepAction::FindReferences
        | RepAction::DiscoverContent
        | RepAction::ScheduleTask
        | RepAction::CsrfPoc
        | RepAction::GraphqlOperations => {
            let (Some(e), Some((req, service, _))) =
                (tab_entry(app), crate::repeater_ops::current_tab(app))
            else {
                feedback::toast(
                    feedback::Level::Warn,
                    "The Repeater tab has no request with a target",
                );
                return;
            };
            let origin = crate::engagement::origin_of(&e);
            let path = e.path.split('?').next().unwrap_or("/");
            match action {
                RepAction::FindReferences => {
                    let address = format!("{origin}{}", e.path);
                    crate::search_view::locate(app, SearchKind::References, address, String::new());
                }
                RepAction::DiscoverContent => app.eng.discovery.open_for(&origin, path),
                RepAction::ScheduleTask => {
                    app.eng.schedule.open_for(&request_url(&req, &service));
                }
                RepAction::GraphqlOperations => app.eng.graphql.open_for(Some(&e), ""),
                _ => app.hist.csrf_poc = Some(crate::ui::csrf_poc_html(&e)),
            }
        }
        other => {
            crate::repeater_ops::apply_action(app, ctx, other);
        }
    }
}

/// Send the selected tab.
pub(crate) fn repeater_send(app: &mut App) {
    let id = {
        let reps = app.shared.repeaters.lock();
        match reps.get(app.repeater.sel.min(reps.len().saturating_sub(1))) {
            Some(r) => r.id,
            None => return,
        }
    };
    repeater_send_tab(app, id);
}

/// Send the tab with id `tab_id` (the selected one, or the one whose target
/// the dialog just set, whatever is selected now).
pub(crate) fn repeater_send_tab(app: &mut App, tab_id: u64) {
    // #1871: the shortcut and the menu come here too. The answer on its way
    // would be lost without a word.
    if app.shared.rep.is_sending(tab_id) {
        crate::feedback::toast(
            crate::feedback::Level::Error,
            "Repeater: this tab still waits for its answer; wait for it or cancel it",
        );
        return;
    }
    // #971 review: while a group send runs, its workers own the members'
    // responses and history; a send of one of them waits for it.
    if crate::repeater_groups::sends_tab(app, tab_id) {
        crate::feedback::toast(
            crate::feedback::Level::Error,
            "Repeater: a group send is running; wait for it or cancel it",
        );
        return;
    }
    let Some(i) = app
        .shared
        .repeaters
        .lock()
        .iter()
        .position(|r| r.id == tab_id)
    else {
        return;
    };
    // #972: Burp sends to the tab's Target; the Host header is just a
    // header (so Host header attacks reach the real server). A tab with no
    // target asks for one first ("Configure target details", prefilled
    // from the Host header); nothing is sent, or changed, until OK.
    let untargeted = app.shared.repeaters.lock()[i].host.trim().is_empty();
    if untargeted {
        open_target_dialog_at(app, i, true);
        return;
    }
    let options = crate::repeater_tab_options::of_tab(app, tab_id);
    if options.update_content_length {
        let mut reps = app.shared.repeaters.lock();
        // The length is that of this tab's own bytes (AR-09).
        app.repeater.sync_body(reps[i].id, &reps[i].request);
        let fixed = update_content_length(&reps[i].request);
        reps[i].request = fixed;
    }
    if options.normalize_line_endings {
        let mut reps = app.shared.repeaters.lock();
        let fixed = crate::repeater_ops::normalize_http1_line_endings(&reps[i].request);
        if fixed != reps[i].request {
            // Only the head changed: the body stays this tab's own.
            reps[i].request = fixed;
            app.repeater
                .keep_body_after_head_change(reps[i].id, &reps[i].request);
        }
    }
    let (request, h, p, https) = {
        let reps = app.shared.repeaters.lock();
        let r = &reps[i];
        (r.request.clone(), r.host.clone(), r.port, r.https)
    };
    let sni = app.repeater.sni.get(&tab_id).cloned();
    // AR-09: this tab's own bytes, for the panes and for the worker.
    app.repeater.sync_body(tab_id, &request);
    let wire = app.repeater.wire(tab_id, &request);
    // The history entry keeps these bytes: a later entry with the same
    // lossy text must not take them over.
    let own_body = app.repeater.body_of(tab_id, &request);
    let r#gen = app.shared.rep.begin(tab_id);
    let sh = app.shared.clone();
    // E-02: Repeater settings > Follow redirections / Process cookies.
    let follow = options.follow_redirections.into();
    // HTTP/1 or HTTP/2 as the request says (Burp's protocol control).
    let mut h2 = crate::repeater_ops::http2_choice(
        &request,
        options.allow_http2_alpn_override,
        options.strip_connection_header_over_http2,
    );
    // Repeater's own connection reuse switches, not the project's.
    h2.reuse = net::ConnReuse {
        h1: Some(options.enable_http1_keep_alive),
        h2: Some(options.enable_http2_connection_reuse),
        // The request goes out as it is written in the tab.
        client_header: true,
    };
    webprobe_core::util::spawn_contained("ui", move || {
        let _tool = net::tool_scope("Repeater");
        let t0 = std::time::Instant::now();
        let service = crate::repeater_ops::Service::new(&h, p, https);
        let stale = || !sh.rep.is_current(r#gen);
        // A streaming response shows in the tab as it arrives.
        let progress = |bytes: &[u8], restart: bool| {
            sh.rep.finish_partial(r#gen, || {
                if let Some(r) = sh.repeaters.lock().iter_mut().find(|r| r.id == tab_id) {
                    if restart {
                        r.response = None;
                    }
                    let shown = r.response.get_or_insert_default();
                    shown.append(bytes);
                    r.result_line = format!("Streaming...\t{} bytes", shown.len());
                }
            });
            sh.wake();
        };
        let fr = crate::repeater_ops::send_following_with(
            &sh,
            &wire,
            &service,
            Some(h2),
            // #972: the tab's "Override SNI" name in the TLS ClientHello.
            sni,
            Some(tab_id),
            follow,
            options.process_cookies_in_redirections,
            options.enforce_protocol_in_redirections,
            options.update_content_length,
            &stale,
            &progress,
        );
        let up = net::Upstream {
            resp: fr.response,
            error: fr.error,
            protocol: fr.protocol,
            timing: None,
            handled: None,
            reusable: false,
            interim: fr.interim,
        };
        let followed = fr.followed;
        // Expanded conversion tags: history keeps what was sent, the editor
        // keeps the tags.
        let expanded = fr.expanded;
        let source = net::RepResponseSource {
            request: fr.request,
            service: webprobe_core::ext_host::HttpService::new(
                &fr.service.host,
                fr.service.port,
                fr.service.https,
            ),
        };
        let protocol = up.protocol;
        // Burp Community 2026.11.2, measured 2026-11-22: even after
        // following redirects, Send leaves the editor byte-identical.
        // Keep handler edits and redirect targets local to the send worker.
        let ms = webprobe_core::util::millis_text(t0.elapsed());
        // Cancelled (or superseded) while in flight: nothing is written. The
        // check and the tab write happen under one lock (finish_with), so a
        // Cancel cannot slip in between.
        let mut line = String::new();
        let shown: Option<net::TabResponse> =
            (up.resp.clone()).map(|r| net::shown_response(r, options.unpack_gzip_deflate).into());
        let finished = sh.rep.finish_with(r#gen, || {
            let mut reps = sh.repeaters.lock();
            let target = reps.iter_mut().find(|r| r.id == tab_id);
            if let Some(r) = target {
                r.response = shown;
                let (sent_req, sent_body) = match &expanded {
                    Some(out) => (
                        String::from_utf8_lossy(out).into_owned(),
                        util::binary_body_of_raw(out),
                    ),
                    None => (request.clone(), own_body),
                };
                r.result_line = match &up.resp {
                    Some(resp) => {
                        // Burp's Repeater status line: "Done" ... "1,976 bytes | 21 millis".
                        let n = resp.len().to_string();
                        let mut grouped = String::new();
                        for (k, ch) in n.chars().enumerate() {
                            if k > 0 && (n.len() - k) % 3 == 0 {
                                grouped.push(',');
                            }
                            grouped.push(ch);
                        }
                        match followed {
                            0 => format!("Done\t{grouped} bytes | {ms} millis | {protocol}"),
                            1 => format!("Done (followed 1 redirection)\t{grouped} bytes | {ms} millis | {protocol}"),
                            n => format!("Done (followed {n} redirections)\t{grouped} bytes | {ms} millis | {protocol}"),
                        }
                    }
                    None => format!("error: {}", up.error.clone().unwrap_or_default()),
                };
                if expanded.is_some() {
                    r.result_line.push_str(" | ");
                    r.result_line.push_str(webprobe_core::conversion_tags::MARK);
                }
                r.response_sources.resize_with(r.history.len(), || None);
                r.response_sources.push(Some(source));
                let entry = net::RepHistoryEntry {
                    request: sent_req,
                    response: net::RepHistoryEntry::kept(r.response.as_deref()),
                    status: r.result_line.clone(),
                    request_body: sent_body,
                };
                r.history.push(entry.into());
                r.hist_pos = r.history.len() - 1;
                net::interim::keep_sent(&sh, tab_id, r.hist_pos, &up.interim);
            }
            line = reps.iter().find(|r| r.id == tab_id).map(|r| r.result_line.clone()).unwrap_or_default();
        });
        // Burp reports the outcome in the status line only; errors still toast.
        if let Some(err) = line.strip_prefix("error: ").filter(|_| finished) {
            crate::feedback::toast(
                crate::feedback::Level::Error,
                format!("Repeater failed: {err}"),
            );
        }
    });
}

/// Repeater Cancel: abandon the tab's in-flight send. The tab is free at once
/// and the late response, if any, never lands (its generation is stale).
pub(crate) fn cancel_repeater_send(shared: &net::Shared, tab: u64) {
    if shared.rep.cancel(tab) {
        // The status line the user sees is the tab's.
        if let Some(r) = shared.repeaters.lock().iter_mut().find(|r| r.id == tab) {
            r.result_line = "Request cancelled".into();
        }
    }
}
