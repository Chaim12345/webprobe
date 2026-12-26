//! UI panel for the loopback-only Collaborator replacement.
//!
//! The required entry point is [`show`]. It exposes explicit start/stop
//! controls for the loopback HTTP and DNS listeners, the current configured
//! ports, visible status and last errors, generated payload tokens/URLs, and
//! the captured interaction list. No cloud payload transport, public DNS
//! resolver, or external service is displayed anywhere in this panel.

use eframe::egui::{self, RichText, Ui};

use crate::collaborator::{CollaboratorState, Interaction, InteractionDetail, MAX_PAYLOADS};
use crate::theme::{self, c};

/// The interaction table as last drawn: its rows in the order shown.
#[derive(Clone, Default)]
struct Rows {
    revision: u64,
    /// The column and direction they are sorted by; `None` when not yet.
    order: Option<(usize, bool)>,
    rows: std::sync::Arc<Vec<Interaction>>,
}

fn hint(ui: &mut Ui, text: &str) {
    ui.add(
        egui::Label::new(RichText::new(text).size(12.0).color(theme::ink_dim()))
            .wrap_mode(egui::TextWrapMode::Wrap),
    );
}

// The legacy green is designed for dark panels. Keep the status cue readable
// on the light Collaborator settings page as well.
fn success_color(palette: theme::Palette) -> egui::Color32 {
    if palette == theme::Palette::Light {
        c(0x2E681C)
    } else {
        crate::theme::good()
    }
}

fn status_label(ui: &mut Ui, running: bool, description: &str, bound: Option<String>) {
    let (text, color) = if running {
        (
            match bound {
                Some(addr) => format!("listening on {addr}"),
                None => format!("starting on {description}"),
            },
            success_color(theme::appearance().0),
        )
    } else {
        ("stopped".to_string(), theme::ink_dim())
    };
    ui.label(RichText::new(text).size(12.0).color(color));
}

fn error_label(ui: &mut Ui, error: Option<String>) {
    if let Some(error) = error {
        ui.add(
            egui::Label::new(
                RichText::new(format!("last error: {error}"))
                    .size(12.0)
                    .color(crate::theme::bad()),
            )
            .wrap_mode(egui::TextWrapMode::Wrap),
        );
    }
}

fn listener_notes(ui: &mut Ui, protocol: &str) {
    if protocol == "HTTP" {
        hint(
            ui,
            "Loopback-only HTTP capture. Sends the request to the local listener and records method, path, headers and body.",
        );
    } else if protocol == "SMTP" {
        hint(
            ui,
            "Loopback-only SMTP capture. Point a local mail relay at this port; every message is accepted, recorded with its payload id and never delivered. While it runs, active scans also try SMTP header injection.",
        );
    } else {
        hint(
            ui,
            "Loopback-only DNS capture. Point a local resolver/client at this port; A and ANY queries are answered with 127.0.0.1.",
        );
    }
}

/// The text of the newest payload as "Copy to clipboard" copies it (with or
/// without the server location, following the checkbox), or `None` before
/// any was generated.
fn last_payload_text(state: &CollaboratorState) -> Option<String> {
    let last = state.payloads().last()?;
    Some(crate::collaborator::payload_text(
        &last.dns_name,
        state.include_server,
    ))
}

/// Burp's Collaborator tab (live 52685): onboarding until "Get started",
/// then the client: Copy to clipboard / Poll now / "Include Collaborator
/// server location", the interactions table and Description / Request to
/// Collaborator / Response from Collaborator. Server and listener settings
/// sit behind the gear.
pub fn show(state: &mut CollaboratorState, ui: &mut egui::Ui, shared: &webprobe_core::net::Shared) {
    poll_registration(state, ui, shared);
    if !state.ui_started {
        ui.add_space(ui.available_height() * 0.25);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new(theme::icon::BROADCAST).size(56.0).color(c(0x26649D)));
            ui.add_space(8.0);
            ui.label(RichText::new("WebProbe Collaborator").strong().size(16.0).color(theme::ink()));
            ui.add_space(8.0);
            ui.label(RichText::new("Collaborator enables you to test whether you can induce an application to interact with an external service via DNS, HTTP, or SMTP. This type of testing makes it easier to discover blind or asynchronous vulnerabilities.").size(12.5).color(theme::ink_dim()));
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.add_space(ui.available_width() / 2.0 - 100.0);
                if ui.button("Learn more").on_hover_text("Payloads come from a public interactsh server or the loopback listeners").clicked() {
                    state.ui_settings = true;
                    state.ui_started = true;
                }
                let gs = egui::Button::new(RichText::new("Get started").strong().color(egui::Color32::WHITE)).fill(theme::accent_strong());
                if ui.add(gs).clicked() {
                    state.ui_started = true;
                }
            });
        });
        return;
    }
    // Copied and sorted when they or the order change, not at every frame.
    let rows_id = egui::Id::unique("collaborator-interactions-rows");
    let mut table_rows: Rows = ui.data(|d| d.get_temp(rows_id)).unwrap_or_default();
    if let Some((revision, mut fresh)) = state.interactions_since(table_rows.revision) {
        fresh.reverse();
        table_rows = Rows {
            revision,
            order: None,
            rows: std::sync::Arc::new(fresh),
        };
    }
    ui.horizontal(|ui| {
        let copy = egui::Button::new(
            RichText::new("Copy to clipboard")
                .strong()
                .color(egui::Color32::WHITE),
        )
        .fill(theme::accent_strong())
        .min_size(egui::vec2(140.0, 24.0));
        if ui
            .add(copy)
            .on_hover_text("Generate a new payload and copy it")
            .clicked()
        {
            let p = state.generate_payload();
            let text = crate::collaborator::payload_text(&p.dns_name, state.include_server);
            ui.ctx().copy_text(text.clone());
            crate::feedback::toast(crate::feedback::Level::Success, format!("Copied {text}"));
        }
        ui.checkbox(
            &mut state.include_server,
            "Include Collaborator server location",
        );
        if ui.button("Poll now").clicked() {
            state.poll_now();
        }
        if ui
            .button("Export")
            .on_hover_text("Copy the interactions table as CSV")
            .clicked()
        {
            let csv = interactions_csv(&state.interactions(), &state.comments);
            ui.ctx().copy_text(csv);
            crate::feedback::toast(
                crate::feedback::Level::Success,
                "Copied the interactions as CSV",
            );
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add_space(8.0);
            if ui
                .add(egui::Button::new(RichText::new(theme::icon::GEAR).size(16.0)).frame(false))
                .on_hover_text("Collaborator server and listeners")
                .clicked()
            {
                state.ui_settings = !state.ui_settings;
            }
            let server = crate::collaborator::server_label(
                state.remote_server().as_deref(),
                state.http.is_running() || state.dns.is_running() || state.smtp.is_running(),
            );
            ui.label(
                RichText::new(format!("Collaborator server: {server}"))
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
        });
    });
    // The payload last generated stays on screen with a copy button beside
    // it, as in Burp: the toast fades, and a new payload would invalidate
    // the old URL for correlation (#383).
    if let Some(text) = last_payload_text(state) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Last payload:")
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
            ui.add(
                egui::Label::new(
                    RichText::new(&text)
                        .monospace()
                        .size(12.5)
                        .color(theme::ink()),
                )
                .selectable(true),
            );
            if ui
                .button("Copy again")
                .on_hover_text("Copy this payload again without generating a new one")
                .clicked()
            {
                ui.ctx().copy_text(text.clone());
                crate::feedback::toast(crate::feedback::Level::Success, format!("Copied {text}"));
            }
        });
    }
    ui.add_space(6.0);
    if state.ui_settings {
        egui::Frame::NONE
            .fill(theme::chrome())
            .stroke(egui::Stroke::new(1.0, theme::line()))
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                settings_panel(state, ui, shared);
            });
        ui.add_space(6.0);
    }
    let cols = [
        crate::table::Column::new("#", 50.0),
        crate::table::Column::new("Time", 150.0),
        crate::table::Column::new("Type", 70.0),
        crate::table::Column::new("Payload", 220.0),
        crate::table::Column::new("Source IP address", 140.0),
        crate::table::Column::new("Comment", 300.0),
    ];
    let mut selected = state.selected;
    let full = ui.available_height();
    // Sort/width state of the interaction table is UI state: it lives in
    // egui's memory, not in the Collaborator engine.
    let tbl_id = egui::Id::unique("collaborator-interactions-table");
    let mut tbl: crate::table::TableState = ui.data_mut(|d| d.get_temp(tbl_id)).unwrap_or_default();
    tbl.sortable = true;
    let order = Some((tbl.sort_col, tbl.sort_asc));
    if table_rows.order != order {
        let rows = std::sync::Arc::make_mut(&mut table_rows.rows);
        // The unsorted order is the newest first; ids go up.
        rows.sort_by_key(|i| std::cmp::Reverse(i.id));
        crate::table::sort_rows(rows, &tbl, |i, col| match col {
            0 => format!("{:020}", i.id),
            1 => format!("{:020}", i.at),
            2 => i.kind().label().to_string(),
            3 => i.token.clone().unwrap_or_default(),
            4 => i.source.clone(),
            // The column shows the note of the user, so that is its order.
            _ => state.comments.get(&i.id).cloned().unwrap_or_default(),
        });
        table_rows.order = order;
    }
    ui.data_mut(|d| d.insert_temp(rows_id, table_rows.clone()));
    let rows = table_rows.rows;
    egui_extras::StripBuilder::new(ui)
        .size(egui_extras::Size::relative(0.45))
        .size(egui_extras::Size::remainder())
        .vertical(|mut col| {
            col.cell(|ui| {
                crate::table::keyboard_select(ui.ctx(), &rows, &mut selected, &mut tbl, 20, |i| i.id);
                let h = ui.available_height();
                let view = tbl.view();
                crate::table::table_body(ui, "collab_rows", &cols, &rows, &mut tbl, 19.0, h, &mut |i, ui| {
                    let rr = egui::Rect::from_min_size(ui.cursor().min, egui::vec2(ui.available_width(), 19.0));
                    if selected == Some(i.id) {
                        ui.painter().rect_filled(rr, 0.0, theme::selection_bg());
                    }
                    let row = ui.horizontal(|ui| {
                        crate::table::cells(ui, &cols, &view, 19.0, &[
                            (0, i.id.to_string(), None),
                            (1, crate::collaborator::interaction_time(i.at), None),
                            (2, i.kind().label().to_string(), None),
                            (3, i.token.clone().unwrap_or_default(), None),
                            (4, i.source.clone(), None),
                            (
                        5,
                        state
                            .comments
                            .get(&i.id)
                            .cloned()
                            .unwrap_or_default(),
                        None,
                    ),
                        ]);
                    }).response.interact(egui::Sense::click());
                    if row.clicked() {
                        selected = Some(i.id);
                    }
                    row.context_menu(crate::table::copy_menu);
                });
            });
            col.cell(|ui| {
                let Some(i) = selected.and_then(|id| rows.iter().find(|x| x.id == id)) else {
                    if rows.is_empty() {
                        ui.add_space(10.0);
                        ui.label(RichText::new(if state.remote_server().is_some() { format!("No interactions yet. The server is polled every {} s; click Poll now to check immediately.", state.poll_secs()) } else { "No interactions yet. Copy a payload, use it in a request, then poll. Configure a server with the gear.".to_string() }).size(12.5).color(theme::ink_dim()));
                    }
                    return;
                };
                ui.horizontal(|ui| {
                    if let Some(v) = crate::msgpane::underline_tabs(ui, &["Description", "Request to Collaborator", "Response from Collaborator"], state.detail_tab, 13.0) {
                        state.detail_tab = v;
                    }
                });
                let id = i.id;
                let mut comment = state.comments.get(&id).cloned().unwrap_or_default();
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Comment").size(12.5).color(theme::ink()));
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut comment)
                                .desired_width(360.0)
                                .hint_text("Note on this interaction"),
                        )
                        .changed()
                    {
                        if comment.is_empty() {
                            state.comments.remove(&id);
                        } else {
                            state.comments.insert(id, comment);
                        }
                    }
                });
                let _ = full;
                egui::ScrollArea::vertical().id_salt("collab_detail").auto_shrink([false, false]).show(ui, |ui| match state.detail_tab {
                    0 => {
                        ui.label(RichText::new(crate::collaborator::describe(i)).size(12.5).color(theme::ink_dim()));
                    }
                    1 => match &i.detail {
                        InteractionDetail::Http(http) => http_details(ui, http),
                        InteractionDetail::Dns(dns) => dns_details(ui, dns),
                        InteractionDetail::Smtp(smtp) => smtp_details(ui, smtp),
                    },
                    _ => {
                        ui.label(RichText::new("The server's reply is a fixed acknowledgement (HTTP 200 with an empty body, or an A record of 127.0.0.1 for DNS).").size(12.5).color(theme::ink_dim()));
                    }
                });
            });
        });
    ui.data_mut(|d| d.insert_temp(tbl_id, tbl));
    state.selected = selected;
}

/// Server and listener configuration (the gear in Burp's client).
/// Report a finished background registration (called by both views).
/// CSV of the interactions table, including comments typed in this session.
pub(crate) fn interactions_csv(
    rows: &[Interaction],
    comments: &std::collections::HashMap<u64, String>,
) -> String {
    let mut out = String::from("#,Time,Type,Payload,Source IP address,Comment\n");
    for i in rows {
        let comment = comments.get(&i.id).map(String::as_str).unwrap_or("");
        out.push_str(&format!(
            "{},{},{},{},{},{}\n",
            i.id,
            crate::collaborator::interaction_time(i.at),
            i.kind().label(),
            csv_cell(&i.token.clone().unwrap_or_default()),
            csv_cell(&i.source),
            csv_cell(comment),
        ));
    }
    out
}

fn csv_cell(value: &str) -> String {
    let safe = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{value}")
    } else {
        value.to_string()
    };
    if safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

fn poll_registration(
    state: &mut CollaboratorState,
    ui: &egui::Ui,
    shared: &webprobe_core::net::Shared,
) {
    match state.finish_registration() {
        Some(Ok(d)) => {
            crate::feedback::toast(
                crate::feedback::Level::Info,
                format!("Collaborator registered on {d}"),
            );
            let (waiting, errors) = shared.oob.keep_callbacks(state);
            // The first answers may be for scans of an earlier run.
            state.poll_now();
            if waiting > 0 {
                crate::feedback::toast(
                    crate::feedback::Level::Info,
                    webprobe_core::util::plurals(format!(
                        "Waiting again for calls to {waiting} id(s) saved in the project"
                    )),
                );
            }
            for e in errors {
                crate::feedback::toast(crate::feedback::Level::Error, e);
            }
        }
        Some(Err(e)) => crate::feedback::toast(
            crate::feedback::Level::Error,
            format!("Collaborator server: {e}"),
        ),
        None if state.is_registering() => ui
            .ctx()
            .request_repaint_after(std::time::Duration::from_millis(200)),
        None => {}
    }
}

/// "Run health check ...": register, make a payload and poll the chosen
/// server once, off the UI thread, and say how each step went.
fn run_health_check(
    state: &CollaboratorState,
    shared: &webprobe_core::net::Shared,
    control: crate::interactsh::Control,
) {
    let server = state.remote_choice.clone();
    let token = state.remote_token.clone();
    let route = control
        .address(&server)
        .map(|(host, _)| shared.upstream_for(&host))
        .unwrap_or_default();
    crate::feedback::toast(
        crate::feedback::Level::Info,
        format!("Checking the Collaborator server {server}…"),
    );
    webprobe_core::util::spawn_contained("collaborator-health", move || {
        let steps = crate::interactsh::health_check(&server, Some(&token), &route, &control);
        let passed = steps.iter().all(|s| s.ok);
        let lines: Vec<String> = steps
            .iter()
            .map(|s| {
                format!(
                    "{}: {} ({})",
                    s.what,
                    if s.ok { "ok" } else { "failed" },
                    s.detail
                )
            })
            .collect();
        crate::feedback::toast(
            if passed {
                crate::feedback::Level::Success
            } else {
                crate::feedback::Level::Error
            },
            format!("Collaborator health check. {}", lines.join("; ")),
        );
    });
}

pub(crate) fn settings_panel(
    state: &mut CollaboratorState,
    ui: &mut egui::Ui,
    shared: &webprobe_core::net::Shared,
) {
    poll_registration(state, ui, shared);
    let settings = webprobe_core::tool_settings::get(shared);
    let mut edited = settings.clone();
    hint(
        ui,
        "Use a public interactsh server, or your own (see docs/collaborator-private-server.md), so targets on the internet can reach the payloads (DNS, HTTP and SMTP); the loopback listeners only see traffic from this machine.",
    );
    ui.add_space(6.0);

    // ------------------------- Public server (interactsh) -------------
    ui.group(|ui| {
        ui.label(RichText::new("Collaborator server (interactsh)").size(13.0).strong().color(theme::ink()));
        let active = state.remote_server();
        ui.horizontal(|ui| {
            ui.add_enabled(
                active.is_none(),
                egui::TextEdit::singleline(&mut state.remote_choice).desired_width(200.0).hint_text("host or host:port"),
            )
            .on_hover_text("A public server from the list, or your own interactsh-server (host or host:port, HTTPS)");
            egui::ComboBox::from_id_salt("collab_remote_server")
                .selected_text("Public")
                .width(70.0)
                .show_ui(ui, |ui| {
                    for srv in crate::interactsh::DEFAULT_SERVERS {
                        ui.selectable_value(&mut state.remote_choice, srv.to_string(), srv);
                    }
                });
            if active.is_some() || state.is_registering() {
                if ui.button("Stop").clicked() {
                    state.keep_session(false);
                    state.stop_remote();
                }
                if state.is_registering() {
                    ui.spinner();
                    ui.label(RichText::new("Registering...").size(12.0).color(theme::ink_dim()));
                }
            } else if ui
                .add_enabled(!edited.collaborator_off, egui::Button::new("Use server"))
                .on_disabled_hover_text("Burp Collaborator is switched off below")
                .clicked()
            {
                state.control = edited.collaborator_control();
                let choice = state.remote_choice.clone();
                // The effective upstream route for the server's host: the
                // OOB control connection honors the configured proxies
                // (a custom server is a distinct destination, not exempt).
                let route = state
                    .control
                    .address(&choice)
                    .map(|(host, _)| shared.upstream_for(&host))
                    .unwrap_or_default();
                state.start_remote_in_background(&choice, route);
            }
        });
        ui.horizontal(|ui| {
            ui.label(RichText::new("Auth token").size(12.0).color(theme::ink_dim()));
            ui.add_enabled(
                active.is_none(),
                egui::TextEdit::singleline(&mut state.remote_token).password(true).desired_width(200.0).hint_text("only for a private server"),
            )
            .on_hover_text("Sent as the Authorization header to a server started with -auth or -token");
        });
        ui.horizontal(|ui| {
            ui.label(RichText::new("Poll every").size(12.0).color(theme::ink_dim()));
            let mut secs = state.poll_secs();
            if ui.add(egui::DragValue::new(&mut secs).range(1..=3600).suffix(" s")).changed() {
                state.set_poll_secs(secs);
            }
            ui.add_space(12.0);
            ui.label(RichText::new("Keep interactions for").size(12.0).color(theme::ink_dim()));
            let mut mins = state.retention_secs() / 60;
            if ui
                .add(egui::DragValue::new(&mut mins).range(0..=10_080).custom_formatter(|v, _| if v == 0.0 { "ever".into() } else { format!("{v} min") }))
                .on_hover_text("0 keeps them until the 500-interaction limit")
                .changed()
            {
                state.set_retention_secs(mins * 60);
            }
        });
        status_label(ui, active.is_some(), "server payloads", active.map(|d| format!("*.{d}")));
        error_label(ui, state.remote_error());
        ui.horizontal(|ui| {
            let label = ui.label(RichText::new("Polling location").size(12.0).color(theme::ink_dim()));
            ui.add(
                egui::TextEdit::singleline(&mut edited.collaborator_polling_location)
                    .desired_width(200.0)
                    .hint_text("optional: host or host:port"),
            )
            .labelled_by(label.id)
            .on_hover_text("Asked for interactions instead of the server's own name, from the next registration or health check");
        });
        ui.checkbox(&mut edited.collaborator_poll_http, "Poll over unencrypted HTTP")
            .on_hover_text("Talk to the server over HTTP from the next registration or health check");
        ui.checkbox(&mut edited.collaborator_off, "Don't use a Collaborator server")
            .on_hover_text("No server is registered and scans get no out-of-band payloads");
        if ui
            .add_enabled(
                !edited.collaborator_off,
                egui::Button::new("Run health check ..."),
            )
            .clicked()
        {
            run_health_check(state, shared, edited.collaborator_control());
        }
    });
    if edited != settings {
        webprobe_core::tool_settings::set(shared, edited);
    }
    ui.add_space(6.0);

    // ------------------------- HTTP listener -------------------------
    ui.group(|ui| {
        ui.label(
            RichText::new("HTTP listener")
                .size(13.0)
                .strong()
                .color(theme::ink()),
        );
        let running = state.http.is_running();
        let mut want_start = false;
        let mut want_stop = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new("port").size(12.0).color(theme::ink_dim()));
            let port_response = ui.add_enabled(
                !running,
                egui::DragValue::new(&mut state.http.port).range(1..=65535),
            );
            if port_response.changed() {
                state.refresh_payload_urls();
            }
            if running {
                if ui.button("Stop HTTP").clicked() {
                    want_stop = true;
                }
            } else if ui.button("Start HTTP").clicked() {
                want_start = true;
            }
        });
        if want_stop {
            state.stop_http();
        }
        if want_start {
            match state.start_http() {
                Ok(_) => crate::feedback::toast(
                    crate::feedback::Level::Success,
                    "Collaborator HTTP listener started",
                ),
                Err(e) => crate::feedback::toast(
                    crate::feedback::Level::Error,
                    format!("Collaborator HTTP listener failed: {e}"),
                ),
            }
        }
        let running_now = state.http.is_running();
        status_label(
            ui,
            running_now,
            "127.0.0.1",
            state.http.bound_addr().map(|addr| addr.to_string()),
        );
        error_label(ui, state.http.last_error());
        listener_notes(ui, "HTTP");
    });

    ui.add_space(4.0);

    // -------------------------- DNS listener -------------------------
    ui.group(|ui| {
        ui.label(
            RichText::new("DNS listener")
                .size(13.0)
                .strong()
                .color(theme::ink()),
        );
        let running = state.dns.is_running();
        let mut want_start = false;
        let mut want_stop = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new("port").size(12.0).color(theme::ink_dim()));
            ui.add_enabled(
                !running,
                egui::DragValue::new(&mut state.dns.port).range(1..=65535),
            );
            if running {
                if ui.button("Stop DNS").clicked() {
                    want_stop = true;
                }
            } else if ui.button("Start DNS").clicked() {
                want_start = true;
            }
        });
        if want_stop {
            state.stop_dns();
        }
        if want_start {
            match state.start_dns() {
                Ok(_) => crate::feedback::toast(
                    crate::feedback::Level::Success,
                    "Collaborator DNS listener started",
                ),
                Err(e) => crate::feedback::toast(
                    crate::feedback::Level::Error,
                    format!("Collaborator DNS listener failed: {e}"),
                ),
            }
        }
        let running_now = state.dns.is_running();
        status_label(
            ui,
            running_now,
            "127.0.0.1",
            state.dns.bound_addr().map(|addr| addr.to_string()),
        );
        error_label(ui, state.dns.last_error());
        listener_notes(ui, "DNS");
    });

    ui.add_space(4.0);

    // -------------------------- SMTP listener ------------------------
    ui.group(|ui| {
        ui.label(
            RichText::new("SMTP listener")
                .size(13.0)
                .strong()
                .color(theme::ink()),
        );
        let running = state.smtp.is_running();
        let mut want_start = false;
        let mut want_stop = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new("port").size(12.0).color(theme::ink_dim()));
            ui.add_enabled(
                !running,
                egui::DragValue::new(&mut state.smtp.port).range(1..=65535),
            );
            if running {
                if ui.button("Stop SMTP").clicked() {
                    want_stop = true;
                }
            } else if ui.button("Start SMTP").clicked() {
                want_start = true;
            }
        });
        if want_stop {
            state.stop_smtp();
        }
        if want_start {
            match state.start_smtp() {
                Ok(_) => crate::feedback::toast(
                    crate::feedback::Level::Success,
                    "Collaborator SMTP listener started",
                ),
                Err(e) => crate::feedback::toast(
                    crate::feedback::Level::Error,
                    format!("Collaborator SMTP listener failed: {e}"),
                ),
            }
        }
        status_label(
            ui,
            state.smtp.is_running(),
            "127.0.0.1",
            state.smtp.bound_addr().map(|addr| addr.to_string()),
        );
        error_label(ui, state.smtp.last_error());
        listener_notes(ui, "SMTP");
    });

    ui.add_space(6.0);

    // ------------------------- Generated tokens ----------------------
    ui.group(|ui| {
        ui.label(
            RichText::new("Generated payloads")
                .size(13.0)
                .strong()
                .color(theme::ink()),
        );
        ui.horizontal(|ui| {
            if ui.button("Generate payload").clicked() {
                let _ = state.generate_payload();
            }
            let count = state.payloads().len();
            ui.label(
                RichText::new(format!("{count} retained (max {MAX_PAYLOADS})"))
                    .size(12.0)
                    .color(theme::ink_dim()),
            );
        });
        let payloads = state.payloads().to_vec();
        if payloads.is_empty() {
            hint(ui, "No payloads generated yet.");
        } else {
            egui::ScrollArea::vertical()
                .id_salt("collab_payload_list")
                .max_height(120.0)
                .show(ui, |ui| {
                    for payload in payloads.iter().rev() {
                        ui.horizontal(|ui| {
                            ui.monospace(
                                RichText::new(payload.http_url.clone())
                                    .size(12.0)
                                    .color(theme::Tokens::current().header_ink),
                            );
                            if ui.small_button("copy HTTP").clicked() {
                                ui.ctx().copy_text(payload.http_url.clone());
                            }
                            let dns_text = format!(
                                "{} (query 127.0.0.1:{})",
                                payload.dns_name, state.dns.port
                            );
                            if ui.small_button("copy DNS").clicked() {
                                ui.ctx().copy_text(dns_text);
                            }
                        });
                        ui.label(
                            RichText::new(format!(
                                "token: {}",
                                payload.token
                            ))
                            .size(12.0)
                            .color(theme::ink_dim()),
                        );
                    }
                });
        }
        match state.remote_server() {
            Some(d) => hint(ui, &format!("Payloads resolve publicly under *.{d}: any DNS lookup, HTTP request or mail to user@<payload> is reported here.")),
            None => hint(ui, "Payload URLs are local-only. They are meaningful only when the corresponding listeners are running on 127.0.0.1."),
        }
    });

    ui.add_space(6.0);
}

fn http_details(ui: &mut Ui, http: &crate::collaborator::HttpInteraction) {
    ui.label(
        RichText::new(format!("{} {} {}", http.method, http.target, http.version))
            .monospace()
            .size(12.0)
            .color(theme::method_color(&http.method)),
    );
    egui::Grid::new("collab_http_headers")
        .num_columns(2)
        .show(ui, |ui| {
            for (name, value) in &http.headers {
                ui.label(
                    RichText::new(name.clone())
                        .monospace()
                        .size(12.0)
                        .color(theme::Tokens::current().header_ink),
                );
                ui.label(
                    RichText::new(value.clone())
                        .monospace()
                        .size(12.0)
                        .color(theme::Tokens::current().editor_ink),
                );
                ui.end_row();
            }
        });
    if !http.body.is_empty() {
        ui.label(
            RichText::new(format!("body ({} bytes)", http.body.len()))
                .size(12.0)
                .color(theme::ink_dim()),
        );
        ui.monospace(
            RichText::new(String::from_utf8_lossy(&http.body).into_owned())
                .size(12.0)
                .color(theme::Tokens::current().editor_ink),
        );
    }
}

fn smtp_details(ui: &mut Ui, smtp: &crate::collaborator::SmtpInteraction) {
    ui.label(
        RichText::new(format!("MAIL FROM: {}", smtp.from))
            .monospace()
            .size(12.0)
            .color(theme::Tokens::current().editor_ink),
    );
    ui.label(
        RichText::new(&smtp.conversation)
            .monospace()
            .size(12.0)
            .color(theme::ink_dim()),
    );
}

fn dns_details(ui: &mut Ui, dns: &crate::collaborator::DnsInteraction) {
    ui.label(
        RichText::new(format!("query: {}", dns.qname))
            .monospace()
            .size(12.0)
            .color(theme::Tokens::current().editor_ink),
    );
    ui.label(
        RichText::new(format!(
            "type: {} ({})  class IN  raw {} bytes",
            dns.qtype_label(),
            dns.qtype,
            dns.raw_query.len()
        ))
        .size(12.0)
        .color(theme::ink_dim()),
    );
    ui.label(
        RichText::new("reply: A 127.0.0.1")
            .size(12.0)
            .color(success_color(theme::appearance().0)),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luminance(color: egui::Color32) -> f64 {
        let channel = |v: u8| {
            let v = f64::from(v) / 255.0;
            if v <= 0.04045 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(color.r()) + 0.7152 * channel(color.g()) + 0.0722 * channel(color.b())
    }

    fn contrast(a: egui::Color32, b: egui::Color32) -> f64 {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn collaborator_text_and_status_are_readable_in_each_palette() {
        for palette in [
            theme::Palette::Light,
            theme::Palette::Dark,
            theme::Palette::HighContrast,
        ] {
            let tokens = theme::Tokens::for_palette(palette);
            for ink in [
                tokens.ink,
                tokens.ink_dim,
                tokens.header_ink,
                tokens.editor_ink,
                success_color(palette),
            ] {
                for background in [tokens.surface, tokens.chrome] {
                    assert!(
                        contrast(ink, background) >= 4.5,
                        "{palette:?}: {ink:?} on {background:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn dark_success_status_keeps_legacy_green() {
        assert_eq!(success_color(theme::Palette::Dark), c(theme::GOOD));
        assert_ne!(success_color(theme::Palette::Light), c(theme::GOOD));
    }

    #[test]
    fn export_quotes_a_comment_that_contains_a_comma() {
        let row = Interaction {
            id: 3,
            at: 0,
            source: "127.0.0.1".into(),
            token: Some("abc".into()),
            detail: InteractionDetail::Http(crate::collaborator::HttpInteraction {
                method: "GET".into(),
                target: "/".into(),
                ..Default::default()
            }),
        };
        let mut comments = std::collections::HashMap::new();
        comments.insert(3, "saw it, twice".into());
        let csv = interactions_csv(&[row], &comments);
        assert!(csv.starts_with("#,Time,Type,Payload,Source IP address,Comment\n"));
        assert!(csv.contains("\"saw it, twice\""), "{csv}");
        assert!(csv.contains(",HTTP,abc,127.0.0.1,"), "{csv}");

        let formula = Interaction {
            id: 4,
            at: 0,
            source: "=1+1".into(),
            token: Some("tok".into()),
            detail: InteractionDetail::Http(crate::collaborator::HttpInteraction {
                method: "GET".into(),
                target: "/".into(),
                ..Default::default()
            }),
        };
        let mut f_comments = std::collections::HashMap::new();
        f_comments.insert(4, "+cmd,test".into());
        let f_csv = interactions_csv(&[formula], &f_comments);
        assert!(
            f_csv.contains(",HTTP,tok,'=1+1,\"'+cmd,test\"\n"),
            "{f_csv}"
        );
    }

    /// #383: the generated payload stays on the tab, follows the "Include
    /// Collaborator server location" checkbox, and "Copy again" does not
    /// generate a new one.
    #[test]
    fn the_last_payload_stays_on_the_tab() {
        let shared = webprobe_core::net::Shared::in_memory();
        let mut state = CollaboratorState::new();
        state.ui_started = true;
        assert_eq!(last_payload_text(&state), None);
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1000.0, 600.0));
        let texts = |state: &mut CollaboratorState| {
            let mut found: Vec<String> = Vec::new();
            for _ in 0..2 {
                let raw = egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                };
                let out = ctx.run_ui(raw, |ui| {
                    egui::CentralPanel::default().show(ui, |ui| show(state, ui, &shared));
                });
                found.clear();
                for cs in &out.shapes {
                    if let egui::epaint::Shape::Text(t) = &cs.shape {
                        found.push(t.galley.text().to_string());
                    }
                }
                out.drop_without_applying_deltas();
            }
            found
        };
        let before = texts(&mut state);
        assert!(!before.iter().any(|t| t == "Last payload:"), "{before:?}");
        let payload = state.generate_payload();
        state.include_server = false;
        let short = crate::collaborator::payload_text(&payload.dns_name, false);
        let shown = texts(&mut state);
        assert!(shown.iter().any(|t| t == "Last payload:"), "{shown:?}");
        assert!(shown.contains(&short), "{shown:?}");
        assert!(shown.iter().any(|t| t == "Copy again"));
        // With the server location the whole name is shown.
        state.include_server = true;
        let full = texts(&mut state);
        assert!(full.contains(&payload.dns_name), "{full:?}");
        // Showing it generates nothing: the newest payload is the same one.
        assert_eq!(state.payloads().len(), 1);
        assert_eq!(
            state.payloads().last().map(|p| p.token.clone()),
            Some(payload.token)
        );
    }
}
