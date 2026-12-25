//! The builder: method, URL, Send, the environment, and the request's
//! sub-tabs.

use std::sync::Arc;

use eframe::egui::{self, RichText, Ui, text::LayoutJob};
use webprobe_core::api_client::{self as engine, Auth, Body, StreamKind};
use webprobe_core::api_workbench::{Vars, unresolved};
use webprobe_core::net;

use crate::{msgpane, theme};

use super::ApiView;
use super::auth::text_row as field;
use super::tabs::RequestTab;

const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

/// The URL with each `{{variable}}` coloured by whether it resolves.
fn url_job(text: &str, vars: &Vars, font: egui::FontId) -> LayoutJob {
    let mut job = LayoutJob::default();
    let format = |color| egui::TextFormat::simple(font.clone(), color);
    let mut rest = text;
    while let Some(i) = rest.find("{{") {
        let Some(j) = rest[i + 2..].find("}}") else {
            break;
        };
        let end = i + j + 4;
        job.append(&rest[..i], 0.0, format(theme::ink()));
        let color = if unresolved(&rest[i..end], vars).is_empty() {
            theme::good()
        } else {
            theme::bad()
        };
        job.append(&rest[i..end], 0.0, format(color));
        rest = &rest[end..];
    }
    job.append(rest, 0.0, format(theme::ink()));
    job
}

/// What hovering the URL says about each variable in it.
fn variable_help(ui: &mut Ui, tab: &RequestTab, names: &[String]) {
    for name in names {
        let line = match tab.context.sources.get(name) {
            Some((value, from)) => format!("{{{{{name}}}}} = {value}  (from the {from})"),
            None if unresolved(&format!("{{{{{name}}}}}"), &tab.context.vars).is_empty() => {
                format!("{{{{{name}}}}}: a built-in value, new on each send")
            }
            None => format!("{{{{{name}}}}}: not set in the environment or the collection"),
        };
        ui.label(line);
    }
}

pub(super) fn environment_selector(view: &ApiView, shared: &net::Shared, ui: &mut Ui) {
    let active = view.active_environment.as_deref();
    let shown = view
        .environments
        .iter()
        .find(|(id, _)| Some(id.as_str()) == active)
        .map_or("No environment", |(_, name)| name.as_str());
    let mut pick: Option<Option<String>> = None;
    egui::ComboBox::from_id_salt("api_environment")
        .selected_text(shown)
        .width(160.0)
        .show_ui(ui, |ui| {
            if ui
                .selectable_label(active.is_none(), "No environment")
                .clicked()
            {
                pick = Some(None);
            }
            for (id, name) in &view.environments {
                if ui
                    .selectable_label(active == Some(id.as_str()), name.as_str())
                    .clicked()
                {
                    pick = Some(Some(id.clone()));
                }
            }
        });
    if let Some(pick) = pick {
        let _ = engine::update(shared, |section| {
            section.active_environment_id = pick;
            Ok::<_, std::convert::Infallible>(())
        });
    }
}

pub fn show(view: &mut ApiView, shared: &Arc<net::Shared>, ui: &mut Ui) {
    ui.horizontal(|ui| {
        if let Some(tab) = view.tabs.get(view.current) {
            ui.label(
                RichText::new(tab.context.path.as_str())
                    .size(12.0)
                    .color(theme::ink_dim()),
            );
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            environment_selector(view, shared, ui);
        });
    });
    let Some(tab) = view.tabs.get_mut(view.current) else {
        return;
    };
    let mut send = false;
    let mut code = false;
    let stream_kind = engine::stream_kind(&tab.draft, &tab.context.vars);
    ui.horizontal(|ui| {
        let before = tab.draft.method.clone();
        egui::ComboBox::from_id_salt("api_method")
            .selected_text(if before.is_empty() {
                "RAW"
            } else {
                before.as_str()
            })
            .width(86.0)
            .show_ui(ui, |ui| {
                for m in METHODS {
                    if ui.selectable_label(before == m, m).clicked() {
                        tab.draft.method = m.to_string();
                    }
                }
            });
        if tab.draft.method != before {
            tab.edited();
        }
        let font = egui::FontId::monospace(theme::mono_size());
        let vars = &tab.context.vars;
        let mut layouter = |ui: &Ui, text: &dyn egui::TextBuffer, _wrap: f32| {
            ui.painter()
                .layout_job(url_job(text.as_str(), vars, font.clone()))
        };
        let scripted = stream_kind.is_none() && tab.has_scripts();
        let beside = if scripted { 330.0 } else { 210.0 };
        let width = (ui.available_width() - beside).max(120.0);
        let field = ui.add(
            egui::TextEdit::singleline(&mut tab.url)
                .id(egui::Id::unique(("api_url", tab.id.as_str())))
                .hint_text("https://api.test/path")
                .desired_width(width)
                .layouter(&mut layouter),
        );
        if field.changed() {
            engine::set_url(&mut tab.draft, &tab.url);
            tab.params_bulk = None;
            tab.edited();
        }
        if field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            send = true;
        }
        if tab.url.contains("{{") && field.hovered() {
            let names = engine::variable_names(&tab.url);
            field.on_hover_ui(|ui| variable_help(ui, tab, &names));
        }
        match stream_kind {
            Some(kind) => {
                let (open, close) = if kind == StreamKind::WebSocket {
                    ("Connect", "Disconnect")
                } else {
                    ("Listen", "Stop")
                };
                if tab.stream.connected() {
                    send = false;
                    if ui.button(close).clicked() {
                        tab.stream.disconnect();
                    }
                } else if ui.button(open).clicked() {
                    send = true;
                }
            }
            None if tab.send.busy() => {
                let stop = if tab.send.scripts_running() {
                    "Stop scripts"
                } else {
                    "Cancel"
                };
                if ui.button(stop).clicked() {
                    tab.send.cancel();
                    send = false;
                }
            }
            None => {
                if ui.button("Send").clicked() {
                    send = true;
                }
            }
        }
        if scripted {
            let mut run = !tab.skip_scripts;
            if ui
                .checkbox(&mut run, "Run scripts")
                .on_hover_text("Run the pre-request and post-response scripts on Send")
                .changed()
            {
                tab.skip_scripts = !run;
            }
        }
        if ui.button("Code").clicked() {
            code = true;
        }
        if ui
            .add_enabled(tab.dirty && !tab.orphan, egui::Button::new("Save"))
            .clicked()
        {
            tab.save(shared);
        }
    });
    match stream_kind {
        Some(kind) if send && !tab.stream.connected() => {
            super::stream::connect(tab, shared, kind, &view.allowed_files);
        }
        None if send && !tab.send.busy() => {
            if tab.runs_scripts() {
                let hosts = &view.runner.script_hosts;
                super::response::start_scripted(tab, shared, &view.allowed_files, hosts);
            } else {
                super::response::start(tab, shared, &view.allowed_files);
            }
        }
        _ => {}
    }
    if code {
        view.dialogs.open_code(shared, tab, &view.allowed_files);
    }
    let names: &[&str] = if stream_kind == Some(StreamKind::WebSocket) {
        &[
            "Params", "Auth", "Headers", "Body", "Raw", "Messages", "Scripts",
        ]
    } else {
        // The request may have been a WebSocket one a moment ago.
        tab.sub = tab.sub.min(5);
        &["Params", "Auth", "Headers", "Body", "Raw", "Scripts"]
    };
    if let Some(sub) = msgpane::sub_tabs(ui, names, tab.sub) {
        tab.sub = sub;
    }
    let section = names.get(tab.sub).copied().unwrap_or_default();
    // A request that does not parse has no fields to edit.
    if tab.draft.method.is_empty() && tab.sub != 4 && section != "Scripts" {
        ui.label(
            RichText::new("This request is kept raw and is sent as typed. Edit it under Raw.")
                .color(theme::ink_dim()),
        );
        return;
    }
    egui::ScrollArea::vertical()
        .id_salt(("api_builder_body", tab.id.as_str(), tab.sub))
        .auto_shrink([false, false])
        .show(ui, |ui| match tab.sub {
            0 => {
                if super::rows::show(ui, "param", &mut tab.draft.params, &mut tab.params_bulk) {
                    tab.url = engine::full_url(&tab.draft);
                    tab.edited();
                }
            }
            1 => {
                auth(tab, ui);
                super::auth::token_row(tab, shared, ui);
            }
            2 => {
                if super::rows::show(ui, "header", &mut tab.draft.headers, &mut tab.headers_bulk) {
                    tab.edited();
                }
            }
            3 => {
                if matches!(tab.draft.body, Body::GraphQl { .. }) {
                    super::graphql::show(tab, shared, ui);
                }
                super::body::show(tab, &mut view.allowed_files, ui);
            }
            _ if section == "Scripts" => {
                if stream_kind.is_some() {
                    ui.label(
                        RichText::new("Scripts do not run on a WebSocket or event stream.")
                            .color(theme::ink_dim()),
                    );
                }
                super::scripts::request_section(tab, &mut view.runner.script_hosts, ui);
            }
            5 => {
                if super::stream::messages(tab, ui) {
                    tab.edited();
                }
            }
            _ => raw(tab, &view.allowed_files, ui),
        });
}

fn auth_name(a: &Auth) -> &'static str {
    match a {
        Auth::Inherit => "Inherit",
        Auth::None => "No auth",
        Auth::Bearer { .. } => "Bearer",
        Auth::Basic { .. } => "Basic",
        Auth::ApiKey { .. } => "API key",
        Auth::Digest { .. } => "Digest",
        Auth::AwsSigV4(_) => "AWS Signature",
        Auth::Hmac(_) => "HMAC",
        Auth::OAuth2(_) => "OAuth 2.0",
        Auth::OAuth1(_) => "OAuth 1.0",
        Auth::Hawk(_) => "Hawk",
        Auth::EdgeGrid(_) => "Akamai EdgeGrid",
        Auth::Other { .. } => "Imported",
    }
}

fn auth(tab: &mut RequestTab, ui: &mut Ui) {
    let current = auth_name(&tab.draft.auth);
    let mut pick = None;
    egui::ComboBox::from_id_salt("api_auth")
        .selected_text(current)
        .width(160.0)
        .show_ui(ui, |ui| {
            for a in [
                Auth::Inherit,
                Auth::None,
                Auth::Bearer {
                    token: String::new(),
                },
                Auth::Basic {
                    username: String::new(),
                    password: String::new(),
                },
                Auth::ApiKey {
                    name: "X-API-Key".into(),
                    value: String::new(),
                    in_query: false,
                },
            ]
            .into_iter()
            .chain(super::auth::kinds())
            {
                let name = auth_name(&a);
                if ui.selectable_label(current == name, name).clicked() && current != name {
                    pick = Some(a);
                }
            }
        });
    let mut changed = false;
    if let Some(a) = pick {
        tab.draft.auth = a;
        changed = true;
    }
    egui::Grid::new("api_auth_fields")
        .num_columns(2)
        .show(ui, |ui| match &mut tab.draft.auth {
            Auth::Inherit => {
                ui.label(format!(
                    "{} from {}",
                    match &tab.context.inherited {
                        Auth::Inherit | Auth::None => "No auth",
                        other => auth_name(other),
                    },
                    tab.context.inherited_from
                ));
                ui.end_row();
            }
            Auth::None => {}
            Auth::Bearer { token } => changed |= field(ui, "Token", token, false),
            Auth::Basic { username, password } => {
                changed |= field(ui, "Username", username, false);
                changed |= field(ui, "Password", password, true);
            }
            Auth::ApiKey {
                name,
                value,
                in_query,
            } => {
                changed |= field(ui, "Key", name, false);
                changed |= field(ui, "Value", value, false);
                ui.label("Add to");
                ui.horizontal(|ui| {
                    changed |= ui.selectable_value(in_query, false, "Header").changed();
                    changed |= ui.selectable_value(in_query, true, "Query").changed();
                });
                ui.end_row();
            }
            Auth::Digest { username, password } => {
                changed |= field(ui, "Username", username, false);
                changed |= field(ui, "Password", password, true);
            }
            Auth::AwsSigV4(c) => changed |= crate::signing_ui::aws_fields(ui, c),
            Auth::OAuth1(c) => changed |= crate::signing_ui::oauth1_fields(ui, c),
            Auth::Hawk(c) => changed |= crate::signing_ui::hawk_fields(ui, c),
            Auth::EdgeGrid(c) => changed |= crate::signing_ui::edgegrid_fields(ui, c),
            Auth::Hmac(c) => changed |= super::auth::hmac_fields(ui, c),
            Auth::OAuth2(c) => changed |= super::auth::oauth_fields(ui, c),
            Auth::Other { .. } => {
                ui.label("An auth kind kept as Postman wrote it.");
                ui.end_row();
            }
        });
    if changed {
        tab.edited();
    }
}

fn raw(tab: &mut RequestTab, allowed: &std::collections::BTreeSet<String>, ui: &mut Ui) {
    tab.raw_edit(allowed);
    if let Some(why) = &tab.raw_error {
        ui.label(RichText::new(why.as_str()).color(theme::bad()));
        return;
    }
    if !tab.draft.method.is_empty() && !matches!(tab.draft.auth, Auth::None) {
        ui.label(
            RichText::new("The request's auth is added when it is sent.")
                .size(12.0)
                .color(theme::ink_dim()),
        );
    }
    let Some(edit) = &mut tab.raw else { return };
    let field = ui.add(
        egui::TextEdit::multiline(&mut edit.text)
            .id(egui::Id::unique(("api_raw", tab.id.as_str())))
            .font(egui::FontId::monospace(theme::mono_size()))
            .interactive(!edit.read_only)
            .desired_rows(10)
            .desired_width(f32::INFINITY),
    );
    if field.changed() {
        tab.raw_typed(allowed);
    }
}
