// Split from ui.rs (L5, issue #35). Item bodies unchanged; visibility
// promoted to pub(crate) where siblings across the split need access.

use super::*;
use crate::dialog::WindowExt as _;

pub(crate) fn proxy(app: &mut App, ui: &mut Ui) {
    // Burp's Proxy sub-tab row: Intercept | HTTP history | WebSockets history |
    // Match and replace | (gear) Proxy settings. The intercept toggle lives on
    // the Intercept tab, not above the row.
    if let Some(sub) = sub_tabs(
        ui,
        &[
            "Intercept",
            "HTTP history",
            "WebSockets history",
            "Match and replace",
            "\u{E270} Proxy settings",
        ],
        app.hist.proxy_sub,
    ) {
        if sub == 4 {
            app.shell.settings_help = SettingsPane::Proxy;
            app.shell.settings_open = true;
        } else {
            app.hist.proxy_sub = sub;
        }
    }
    ui.add_space(4.0);
    match app.hist.proxy_sub {
        0 => proxy_intercept(app, ui),
        1 => proxy_history(app, ui),
        // B-09: WebSockets history with direction/search filters.
        2 => crate::repeater_ops::ws_history_view(app, ui),
        3 => proxy_match_replace(app, ui),
        _ => crate::settings_dialog::proxy_options(app, ui),
    }
}

pub(crate) fn proxy_match_replace(app: &mut App, ui: &mut Ui) {
    ui.heading(
        RichText::new("HTTP match and replace rules")
            .color(theme::ink())
            .size(15.0),
    );
    ui.add_space(4.0);
    ui.label(RichText::new("Use these settings to automatically replace parts of HTTP requests and responses passing through the Proxy.").size(12.5).color(theme::ink_faint()));
    ui.add_space(6.0);
    // #941: two HTTP tables and the WebSocket one no longer fit a window,
    // so the tab scrolls and the lower rules stay reachable.
    egui::ScrollArea::vertical()
        .id_salt("proxy_match_replace")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // #939: Burp's checkbox above the HTTP rules; off by default.
            let mut in_scope = crate::net::mr_in_scope_only(&app.shared);
            if ui
                .checkbox(&mut in_scope, "Only apply to in-scope items")
                .on_hover_text("When on, the HTTP rules leave requests outside the target scope, and their responses, unchanged")
                .changed()
            {
                crate::net::set_mr_in_scope_only(&app.shared, in_scope);
            }
            crate::conversion_tags_ui::switch(
                app,
                ui,
                webprobe_core::conversion_tags::TagTool::MatchReplace,
            );
            mr_table(ui, app, true);
            ui.add_space(6.0);
            mr_table(ui, app, false);
            // The WebSocket rules table under the HTTP rules, with its own
            // "Only apply to in-scope items", as Burp shows the tab.
            ui.add_space(12.0);
            crate::proxy_settings::ws_match_replace(app, ui);
        });
}

pub(crate) fn proxy_intercept(app: &mut App, ui: &mut Ui) {
    // Burp's Intercept tab (live 52685): toolbar [Intercept on/off] [Forward]
    // [Drop] ... [Open browser] (?) (Options), then the held-messages table
    // and the selected message, or the "Intercept is off/on" empty state.
    // Held items stay queued (the proxy keeps waiting) until Forward or Drop.
    // P-06/B-09: the table lists HTTP requests and WebSocket messages; the
    // Options button (Burp's Zube) picks its columns.
    let on = app.shared.intercept.on.load(Ordering::SeqCst);
    let rows: Vec<u64> = {
        let queue = app.shared.intercept.queue.lock();
        queue.iter().map(|i| i.id).collect()
    };
    // Keep the selected row while it is held; otherwise the oldest.
    if !rows.iter().any(|id| Some(*id) == app.rops.intercept_sel) {
        app.rops.intercept_sel = rows.first().copied();
    }
    let head = {
        let q = app.shared.intercept.queue.lock();
        app.rops
            .intercept_sel
            .and_then(|id| q.iter().find(|i| i.id == id))
            .map(|i| {
                (
                    i.id,
                    i.host.clone(),
                    i.port,
                    // Copied only when the row was just selected.
                    (app.icpt.cur != Some(i.id)).then(|| i.edited.clone()),
                    i.kind,
                    q.len(),
                )
            })
    };
    let mut forward = false;
    let mut drop = false;
    ui.horizontal(|ui| {
        ui.add_space(14.0);
        let label = format!(
            "{}  Intercept {}",
            if on {
                theme::icon::TOGGLE_RIGHT
            } else {
                theme::icon::TOGGLE_LEFT
            },
            if on { "on" } else { "off" }
        );
        let b = egui::Button::new(RichText::new(label).strong().color(if on {
            egui::Color32::WHITE
        } else {
            theme::ink()
        }))
        .fill(if on { c(0x26649D) } else { theme::header_bg() })
        .min_size(egui::vec2(160.0, 22.0));
        if ui
            .add(b)
            .on_hover_text("Toggle message interception (Ctrl+T)")
            .clicked()
        {
            set_intercept(app, !on);
        }
        ui.add_space(8.0);
        let has = head.is_some();
        // Burp's split buttons: the arrow picks the mode, the button runs it.
        if ui
            .add(
                crate::widgets::SplitButton::new("Forward", "Forward all", &mut app.icpt.fwd_all)
                    .icon(theme::icon::ARROW_RIGHT)
                    .enabled(has),
            )
            .clicked()
        {
            forward = true;
        }
        ui.add_space(8.0);
        if ui
            .add(
                crate::widgets::SplitButton::new("Drop", "Drop all", &mut app.icpt.drop_all)
                    .enabled(has),
            )
            .clicked()
        {
            drop = true;
        }
        let request_held = matches!(
            head.as_ref().map(|h| h.4),
            Some(net::InterceptKind::Request { .. })
        );
        if ui
            .add_enabled(request_held, egui::Button::new("Edit target"))
            .on_hover_text("Send this request to a different host and port")
            .clicked()
            && let Some((id, host, port, _, _, _)) = &head
        {
            app.icpt.target_id = Some(*id);
            app.icpt.target_host = host.clone();
            app.icpt.target_port = port.to_string();
            app.icpt.target_open = true;
        }
        if let Some((_, _, _, _, _, n)) = &head {
            ui.add_space(10.0);
            ui.label(
                RichText::new(format!("{n} held"))
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add_space(10.0);
            // P-06: Burp's overflow ("Options") button at the far right.
            egui::menu::MenuButton::new(RichText::new(theme::icon::DOTS_THREE_VERTICAL).size(14.0))
                .config(
                    egui::menu::MenuConfig::new()
                        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside),
                )
                .ui(ui, |ui| {
                    crate::repeater_ops::intercept_options_menu(ui, &mut app.rops);
                })
                .0
                .on_hover_text("Options");
            let _ = ui
                .add(
                    egui::Button::new(RichText::new(theme::icon::QUESTION).size(16.0)).frame(false),
                )
                .on_hover_text("Held messages wait here until you forward or drop them.");
            if ui
                .add(
                    egui::Button::new(
                        RichText::new(format!("{}  Open browser", theme::icon::GLOBE)).strong(),
                    )
                    .min_size(egui::vec2(140.0, 22.0)),
                )
                .on_hover_text("Open pre-configured browser")
                .clicked()
            {
                crate::browser_launch_task::launch_preconfigured_browser(&app.shared);
            }
        });
    });
    ui.add_space(8.0);

    let Some((id, host, port, edited, kind, _)) = head else {
        ui.add_space(ui.available_height() * 0.28);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new(theme::icon::TRAFFIC_SIGNAL).size(56.0).color(c(0x26649D)));
            ui.add_space(8.0);
            ui.label(RichText::new(if on { "Intercept is on" } else { "Intercept is off" }).strong().size(18.0).color(theme::ink()));
            ui.add_space(8.0);
            ui.label(RichText::new(if on {
                "Messages between WebProbe's browser and your target servers are held here. This enables you to analyze and modify these messages, before you forward them."
            } else {
                "If you turn Intercept on, messages between WebProbe's browser and your target servers are held here. This enables you to analyze and modify these messages, before you forward them."
            }).size(12.5).color(theme::ink_dim()));
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.add_space(ui.available_width() / 2.0 - 120.0);
                if ui.button("Learn more").clicked() {
                    app.tab = Tab::Discover;
                }
                let ob = egui::Button::new(RichText::new("Open browser").strong().color(egui::Color32::WHITE)).fill(theme::accent_strong());
                if ui.add(ob).clicked() {
                    crate::browser_launch_task::launch_preconfigured_browser(&app.shared);
                }
            });
        });
        return;
    };
    if let Some(edited) = edited {
        // Switching rows keeps the edit made to the previous message.
        if let Some(prev) = app.icpt.cur
            && let Some(item) = app
                .shared
                .intercept
                .queue
                .lock()
                .iter_mut()
                .find(|i| i.id == prev)
        {
            item.edited = app.icpt.text.clone();
        }
        app.icpt.cur = Some(id);
        app.icpt.text = edited;
    }
    let table_h = (rows.len() as f32 * 20.0 + 4.0).clamp(24.0, 140.0);
    crate::repeater_ops::intercept_table(ui, &app.shared, &mut app.rops, &rows, table_h);
    ui.add_space(6.0);
    let (heading, title) = match kind {
        net::InterceptKind::Request { https } => {
            let svc = crate::repeater_ops::Service::new(&host, port, https || port == 443);
            (format!("Request to {}", svc.origin()), "Request")
        }
        net::InterceptKind::Response { https } => {
            let svc = crate::repeater_ops::Service::new(&host, port, https || port == 443);
            (format!("Response from {}", svc.origin()), "Response")
        }
        net::InterceptKind::WebSocket { to_server: true } => {
            (format!("WebSocket message to server {host}"), "Message")
        }
        net::InterceptKind::WebSocket { to_server: false } => (
            format!("WebSocket message to client from {host}"),
            "Message",
        ),
    };
    ui.horizontal(|ui| {
        ui.add_space(14.0);
        ui.label(
            RichText::new(heading)
                .strong()
                .size(13.0)
                .color(theme::ink()),
        );
    });
    let h = ui.available_height();
    // A WebSocket payload is not an HTTP message: pasted LF stays LF.
    app.icpt.pane.crlf_paste = matches!(
        kind,
        net::InterceptKind::Request { .. } | net::InterceptKind::Response { .. }
    );
    let mut convert = None;
    let mut menu =
        |ui: &mut Ui, _sel: Option<String>| crate::convert_body_ui::menu(ui, &mut convert);
    let request = matches!(kind, net::InterceptKind::Request { .. });
    // The extensions' message editors have the request shown, and a change
    // made there comes back (#1769).
    app.icpt.pane.editors = Default::default();
    if let net::InterceptKind::Request { https } = kind {
        let shown = crate::ext_follow::Shown {
            tool: "Proxy",
            target: format!("Intercept:{id}"),
            version: (0, 0),
            text: Some(&app.icpt.text),
        };
        let edit = app.ext.follow.show(&app.shared, ui.ctx(), shown, || {
            let request = crate::ext_follow::request_of(&app.icpt.text);
            let service = webprobe_core::ext_host::HttpService::new(&host, port, https);
            move |_: &net::Shared| {
                crate::ext_follow::fits(request.len(), 0).then(|| {
                    webprobe_core::ext_host::MenuMessage {
                        request,
                        service,
                        ..Default::default()
                    }
                })
            }
        });
        if let Some(raw) = edit {
            util::remember_binary_body(&raw);
            app.icpt.text = String::from_utf8_lossy(&raw).into_owned();
        }
        app.icpt.pane.editors = app.ext.follow.editors(false);
    }
    crate::msgpane::editable_pane_ex(
        ui,
        "intercept_edit",
        title,
        &mut app.icpt.text,
        &mut app.icpt.pane,
        h,
        request.then_some(&mut menu as crate::msgpane::PaneMenu),
    );
    if let Some(editor) = app.icpt.pane.editor_picked.take() {
        app.ext.follow.raise(&app.shared, ui.ctx(), editor);
    }
    if let Some(to) = convert {
        crate::convert_body_ui::apply(&mut app.icpt.text, to);
    }
    if forward || drop {
        let all = if drop {
            app.icpt.drop_all
        } else {
            app.icpt.fwd_all
        };
        if all {
            if let Some(item) = app
                .shared
                .intercept
                .queue
                .lock()
                .iter_mut()
                .find(|i| i.id == id)
            {
                item.edited = app.icpt.text.clone();
            }
            let n = net::intercept_release_all(&app.shared, drop);
            app.shared.log(&webprobe_core::util::plurals(format!(
                "{} {n} held message(s)",
                if drop { "dropped" } else { "forwarded" }
            )));
        } else {
            net::intercept_release(
                &app.shared,
                id,
                drop,
                (!drop).then(|| app.icpt.text.clone()),
            );
            app.shared.log(&format!(
                "{} {host} message",
                if drop { "dropped" } else { "forwarded" }
            ));
        }
        app.icpt.cur = None;
        app.rops.intercept_sel = None;
    }
    edit_target_window(app, ui);
}

/// Same window shape as Repeater's "Configure target details": `ui.ctx()`,
/// fields edited in the closure. The proxy connects to the Host header of
/// the forwarded bytes (`host_of`), so Apply rewrites that header.
pub(crate) fn edit_target_window(app: &mut App, ui: &mut Ui) {
    if !app.icpt.target_open {
        return;
    }
    let mut open = true;
    crate::dialog::window("Edit target")
        .default_pos(crate::theme::window_pos(ui.ctx()))
        .resizable(false)
        .show_dialog(ui.ctx(), &mut open, |ui| {
            ui.label(
                RichText::new("The proxy connects to this host after you forward.")
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
            ui.add_space(6.0);
            egui::Grid::new("intercept_target")
                .num_columns(2)
                .show(ui, |ui| {
                    ui.label("Host:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.icpt.target_host).desired_width(220.0),
                    );
                    ui.end_row();
                    ui.label("Port:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.icpt.target_port).desired_width(80.0),
                    );
                    ui.end_row();
                });
            ui.add_space(8.0);
            if ui.button(RichText::new("Apply").strong()).clicked() {
                let port = app.icpt.target_port.trim().parse::<u16>().unwrap_or(0);
                if port != 0
                    && let Some(host) =
                        crate::repeater_ops::normalize_target_host(&app.icpt.target_host)
                    && let Some(id) = app.icpt.target_id
                {
                    let mut q = app.shared.intercept.queue.lock();
                    if let Some(item) = q.iter_mut().find(|i| i.id == id) {
                        let src = if app.icpt.cur == Some(id) {
                            app.icpt.text.as_str()
                        } else {
                            item.edited.as_str()
                        };
                        let updated = crate::repeater_ops::retarget_request(src, &host, port);
                        item.edited = updated.clone();
                        item.host = host;
                        item.port = port;
                        if app.icpt.cur == Some(id) {
                            app.icpt.text = updated;
                        }
                    }
                }
                app.icpt.target_open = false;
                app.icpt.target_id = None;
            }
        });
    if !open {
        app.icpt.target_open = false;
        app.icpt.target_id = None;
    }
}

/// Intercept on/off. Turning it off releases every held message unchanged
/// except for edits already made, as Burp forwards automatically while off.
pub(crate) fn set_intercept(app: &mut App, on: bool) {
    if !on
        && let Some(id) = app.icpt.cur.take()
        && let Some(item) = app
            .shared
            .intercept
            .queue
            .lock()
            .iter_mut()
            .find(|i| i.id == id)
    {
        item.edited = app.icpt.text.clone();
    }
    net::set_intercept(&app.shared, on);
}
