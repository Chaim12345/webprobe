// Proxy settings sections that follow Burp's Settings > Tools > Proxy page:
// the listeners table, the CA certificate buttons and the request
// interception rules table.

use crate::dialog::WindowExt as _;
use crate::widgets::{RowAct, RowMenu, settled};
use eframe::egui::{self, RichText, Ui};

use crate::App;
use crate::feedback::{self, Level};
use crate::intercept_rules::{InterceptRule, Kind, Operator};
use crate::net;
use crate::theme;
use std::sync::atomic::Ordering;

fn heading(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).color(theme::ink()).size(14.0).strong());
    ui.add_space(4.0);
}

fn cell(ui: &mut Ui, width: f32, text: &str, colour: egui::Color32) {
    ui.add_sized(
        [width, 18.0],
        egui::Label::new(RichText::new(text).size(12.5).color(colour))
            .truncate()
            .halign(egui::Align::Min),
    );
}

/// Burp's proxy listeners table: Running, Interface, Invisible, Redirect,
/// Certificate, TLS protocols, with Add / Edit / Remove. WebProbe listeners
/// also serve a client that knows of no proxy, over plain HTTP and over TLS:
/// Invisible always says so. The certificate and the TLS protocols of the selected listener
/// are set below the table (#2157).
pub fn listeners_table(app: &mut App, ui: &mut Ui) {
    heading(ui, "Proxy listeners");
    let sel_id = egui::Id::unique("proxy_listener_selected");
    let draft_id = egui::Id::unique("proxy_listener_draft");
    let mut selected: Option<usize> = ui.data_mut(|d| d.get_temp(sel_id)).unwrap_or(None);
    let (mut bind, mut port): (String, String) = ui
        .data_mut(|d| d.get_temp(draft_id))
        .unwrap_or_else(|| ("127.0.0.1".to_string(), String::new()));
    let status = net::listener_status(&app.shared);
    let specs = net::listener_specs(&app.shared);
    const W: [f32; 7] = [62.0, 170.0, 70.0, 150.0, 90.0, 110.0, 60.0];
    egui::Grid::new("proxy_listeners")
        .striped(crate::ui_prefs::striped())
        .num_columns(7)
        .spacing([10.0, 3.0])
        .show(ui, |ui| {
            for (head, w) in [
                "Running",
                "Interface",
                "Invisible",
                "Redirect",
                "Certificate",
                "TLS protocols",
                "HTTP/2",
            ]
            .iter()
            .zip(W)
            {
                cell(ui, w, head, theme::ink_faint());
            }
            ui.end_row();
            for (i, (addr, running, error)) in status.iter().enumerate() {
                let row_colour = if selected == Some(i) {
                    theme::accent()
                } else {
                    theme::ink()
                };
                // Burp's "Running" box: what is asked for. Beside it, that a
                // listener asked to run does not (its error is below).
                let mut on = match i.checked_sub(1) {
                    None => !app.shared.listen.off.load(Ordering::SeqCst),
                    Some(extra) => specs.get(extra).is_some_and(|s| s.enabled),
                };
                let stopped = on && !*running;
                let toggled = ui
                    .allocate_ui_with_layout(
                        egui::vec2(W[0], 18.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_min_width(W[0]);
                            let toggled = ui.checkbox(&mut on, "").changed();
                            if stopped {
                                ui.label(
                                    RichText::new("stopped")
                                        .size(12.5)
                                        .color(crate::theme::bad()),
                                );
                            }
                            toggled
                        },
                    )
                    .inner;
                if toggled && let Err(e) = net::set_listener_enabled(&app.shared, i, on) {
                    feedback::toast(Level::Error, e);
                }
                if ui
                    .add_sized(
                        [W[1], 18.0],
                        egui::Label::new(
                            RichText::new(addr.as_str())
                                .monospace()
                                .size(12.5)
                                .color(row_colour),
                        )
                        .sense(egui::Sense::click()),
                    )
                    .clicked()
                {
                    selected = Some(i);
                    if let Some((b, p)) = addr.rsplit_once(':') {
                        bind = b.to_string();
                        port = p.to_string();
                    }
                }
                cell(ui, W[2], "HTTP, TLS", theme::ink_dim());
                let listener_port = addr
                    .rsplit_once(':')
                    .and_then(|(_, p)| p.parse::<u16>().ok());
                let redirect = listener_port
                    .and_then(|lp| app.shared.listen.redirects.lock().get(&lp).cloned());
                cell(
                    ui,
                    W[3],
                    &redirect.map(|to| to.to_string()).unwrap_or_default(),
                    theme::ink(),
                );
                let tls = listener_port.map(|lp| {
                    let waits = net::listener_certificate_waits(&app.shared, lp);
                    (net::listener_tls(&app.shared, lp), waits)
                });
                let (tls, waits) = tls.unwrap_or_default();
                let certificate_colour = if waits {
                    theme::bad()
                } else {
                    theme::ink_dim()
                };
                cell(ui, W[4], &certificate_cell(&tls, waits), certificate_colour);
                cell(ui, W[5], &protocols_cell(&tls), theme::ink_dim());
                // Burp's per-listener "Support HTTP/2".
                let mut h2 = net::listener_supports_http2(
                    &app.shared,
                    if i == 0 { None } else { listener_port },
                );
                if ui
                    .checkbox(&mut h2, "")
                    .on_hover_text(
                        "Support HTTP/2: HTTPS clients may negotiate h2 with this listener",
                    )
                    .changed()
                {
                    net::set_listener_http2(&app.shared, i, h2);
                }
                ui.end_row();
                if let Some(err) = error {
                    ui.label("");
                    ui.label(
                        RichText::new(err.as_str())
                            .size(12.0)
                            .color(crate::theme::bad()),
                    );
                    ui.end_row();
                }
            }
        });
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Bind to")
                .size(12.0)
                .color(theme::ink_faint()),
        );
        ui.add(
            egui::TextEdit::singleline(&mut bind)
                .desired_width(120.0)
                .font(egui::TextStyle::Monospace),
        );
        ui.label(RichText::new("port").size(12.0).color(theme::ink_faint()));
        ui.add(
            egui::TextEdit::singleline(&mut port)
                .desired_width(60.0)
                .font(egui::TextStyle::Monospace),
        );
        let parsed = port.trim().parse::<u16>().ok().filter(|p| *p > 0);
        let apply =
            |app: &mut App, specs: Vec<net::ListenerSpec>, done: String| match net::set_listeners(
                &app.shared,
                specs,
            ) {
                Ok(()) => feedback::toast(Level::Success, done),
                Err(e) => feedback::toast(Level::Error, e),
            };
        if ui.button("Add").clicked() {
            match parsed {
                Some(p) => {
                    let mut specs = net::listener_specs(&app.shared);
                    specs.push(net::ListenerSpec::new(bind.trim(), p));
                    apply(app, specs, format!("Listener added on {}:{p}", bind.trim()));
                }
                None => feedback::toast(Level::Error, "Port must be 1-65535"),
            }
        }
        // Row 0 is the primary listener (its port is the "Listen on" field
        // above); the extra listeners are rows 1.. and map to specs 0..
        let extra = selected.and_then(|i| i.checked_sub(1));
        if ui
            .add_enabled(extra.is_some(), egui::Button::new("Edit"))
            .on_disabled_hover_text("Select an extra listener; the primary port is set above")
            .clicked()
        {
            if let (Some(index), Some(p)) = (extra, parsed) {
                let mut specs = net::listener_specs(&app.shared);
                if index < specs.len() {
                    let was = specs[index].port;
                    specs[index] = net::ListenerSpec {
                        bind: bind.trim().to_string(),
                        port: p,
                        ..specs[index].clone()
                    };
                    apply(
                        app,
                        specs,
                        format!("Listener changed to {}:{p}", bind.trim()),
                    );
                    move_redirect(&app.shared, was, Some(p));
                }
            } else {
                feedback::toast(Level::Error, "Port must be 1-65535");
            }
        }
        if ui
            .add_enabled(extra.is_some(), egui::Button::new("Remove"))
            .clicked()
            && let Some(index) = extra
        {
            let mut specs = net::listener_specs(&app.shared);
            if index < specs.len() {
                let was = specs.remove(index).port;
                apply(app, specs, "Listener removed".to_string());
                move_redirect(&app.shared, was, None);
                selected = None;
            }
        }
    });
    // Redirect to host / port for the selected listener (Burp: Edit listener
    // > Request handling).
    let redirect_id = egui::Id::unique("proxy_listener_redirect_draft");
    let (filled_for, mut target, mut force_tls): (Option<u16>, String, bool) =
        ui.data_mut(|d| d.get_temp(redirect_id)).unwrap_or_default();
    let selected_port = selected
        .and_then(|i| status.get(i))
        .and_then(|(addr, _, _)| {
            addr.rsplit_once(':')
                .and_then(|(_, p)| p.parse::<u16>().ok())
        });
    if let Some(port) = selected_port.filter(|port| filled_for != Some(*port))
        && let Some(to) = app.shared.listen.redirects.lock().get(&port)
    {
        (target, force_tls) = (to.typed(), to.force_tls);
    }
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Redirect the selected listener to")
                .size(12.0)
                .color(theme::ink_faint()),
        );
        ui.add(
            egui::TextEdit::singleline(&mut target)
                .hint_text("host:port")
                .desired_width(170.0)
                .font(egui::TextStyle::Monospace),
        )
        .on_hover_text(
            "host:port, or only a host or only :port. The part left out is as the client asked.",
        );
        ui.checkbox(&mut force_tls, "Force use of TLS")
            .on_hover_text(
                "Use TLS to that server for every request, also when the client sent plain HTTP",
            );
        if ui
            .add_enabled(selected_port.is_some(), egui::Button::new("Set redirect"))
            .on_disabled_hover_text("Select a listener first")
            .clicked()
        {
            match (selected_port, parse_redirect(&target)) {
                (Some(lp), Some((host, port))) => {
                    let to = net::Redirect {
                        host,
                        port,
                        force_tls,
                    };
                    feedback::toast(
                        Level::Success,
                        format!("Listener {lp} now redirects every request to {to}"),
                    );
                    app.shared.listen.redirects.lock().insert(lp, to);
                }
                _ => feedback::toast(Level::Error, "Enter host:port, only a host or only :port"),
            }
        }
        if ui
            .add_enabled(selected_port.is_some(), egui::Button::new("Clear redirect"))
            .clicked()
            && let Some(lp) = selected_port
        {
            app.shared.listen.redirects.lock().remove(&lp);
        }
    });
    listener_tls_rows(app, ui, selected_port);
    ui.data_mut(|d| {
        d.insert_temp(sel_id, selected);
        d.insert_temp(draft_id, (bind, port));
        d.insert_temp(redirect_id, (selected_port, target, force_tls));
    });
}

/// What the "Certificate" column says of a listener.
fn certificate_cell(tls: &net::ListenerTls, waits: bool) -> String {
    match &tls.certificate {
        net::CertificateMode::PerHost => "Per-host".into(),
        net::CertificateMode::SelfSigned => "Self-signed".into(),
        net::CertificateMode::FixedHost { host } => host.clone(),
        net::CertificateMode::Custom { .. } if waits => "File, not open".into(),
        net::CertificateMode::Custom { .. } => "File".into(),
    }
}

/// What the "TLS protocols" column says of a listener.
fn protocols_cell(tls: &net::ListenerTls) -> String {
    if tls.protocols.is_empty() {
        return "Default".into();
    }
    let names: Vec<&str> = tls.protocols.iter().map(|p| protocol_label(*p)).collect();
    names.join(", ")
}

fn protocol_label(protocol: webprobe_core::tls::ListenerProtocol) -> &'static str {
    match protocol {
        webprobe_core::tls::ListenerProtocol::Tls12 => "TLS 1.2",
        webprobe_core::tls::ListenerProtocol::Tls13 => "TLS 1.3",
    }
}

/// The certificate modes in the order of the menu.
const CERTIFICATE_MODES: [&str; 4] = [
    "One for each host, signed by WebProbe's CA",
    "Self-signed",
    "One host name, signed by WebProbe's CA",
    "From a PKCS#12 file",
];

/// The TLS settings of a listener while they are edited.
#[derive(Clone)]
struct TlsDraft {
    /// The listener port the draft was read from.
    of: Option<u16>,
    /// An index of [`CERTIFICATE_MODES`].
    mode: usize,
    host: String,
    file: String,
    /// Used once to open the file, then emptied.
    password: String,
    tls12: bool,
    tls13: bool,
}

impl TlsDraft {
    fn of(port: Option<u16>, tls: &net::ListenerTls) -> TlsDraft {
        use webprobe_core::tls::ListenerProtocol::{Tls12, Tls13};
        let (mode, host, file) = match &tls.certificate {
            net::CertificateMode::PerHost => (0, "", ""),
            net::CertificateMode::SelfSigned => (1, "", ""),
            net::CertificateMode::FixedHost { host } => (2, host.as_str(), ""),
            net::CertificateMode::Custom { file } => (3, "", file.as_str()),
        };
        let usual = tls.protocols.is_empty();
        TlsDraft {
            of: port,
            mode,
            host: host.to_string(),
            file: file.to_string(),
            password: String::new(),
            tls12: usual || tls.protocols.contains(&Tls12),
            tls13: usual || tls.protocols.contains(&Tls13),
        }
    }

    /// The settings the draft stands for; None with no protocol ticked.
    fn settings(&self) -> Option<net::ListenerTls> {
        use webprobe_core::tls::ListenerProtocol::{Tls12, Tls13};
        let certificate = match self.mode {
            1 => net::CertificateMode::SelfSigned,
            2 => net::CertificateMode::FixedHost {
                host: self.host.clone(),
            },
            3 => net::CertificateMode::Custom {
                file: self.file.trim().to_string(),
            },
            _ => net::CertificateMode::PerHost,
        };
        let protocols = match (self.tls12, self.tls13) {
            (false, false) => return None,
            // Both is the usual set, which is kept as no list.
            (true, true) => Vec::new(),
            (true, false) => vec![Tls12],
            (false, true) => vec![Tls13],
        };
        Some(net::ListenerTls {
            certificate,
            protocols,
        })
    }
}

/// The certificate and the TLS protocols of the selected listener (Burp:
/// Edit listener > Certificate, and > TLS protocols).
fn listener_tls_rows(app: &mut App, ui: &mut Ui, selected_port: Option<u16>) {
    let id = egui::Id::unique("proxy_listener_tls_draft");
    let mut draft: TlsDraft = ui
        .data_mut(|d| d.get_temp(id))
        .unwrap_or_else(|| TlsDraft::of(None, &net::ListenerTls::default()));
    if draft.of != selected_port {
        let tls = selected_port.map(|lp| net::listener_tls(&app.shared, lp));
        draft = TlsDraft::of(selected_port, &tls.unwrap_or_default());
    }
    let faint = |text: &str| RichText::new(text).size(12.0).color(theme::ink_faint());
    ui.horizontal_wrapped(|ui| {
        ui.label(faint("Certificate of the selected listener"));
        egui::ComboBox::from_id_salt("proxy_listener_certificate")
            .width(270.0)
            .selected_text(CERTIFICATE_MODES[draft.mode.min(3)])
            .show_ui(ui, |ui| {
                for (i, name) in CERTIFICATE_MODES.iter().enumerate() {
                    ui.selectable_value(&mut draft.mode, i, *name);
                }
            });
        match draft.mode {
            2 => {
                ui.add(
                    egui::TextEdit::singleline(&mut draft.host)
                        .hint_text("host name")
                        .desired_width(170.0)
                        .font(egui::TextStyle::Monospace),
                );
            }
            3 => {
                ui.add(
                    egui::TextEdit::singleline(&mut draft.file)
                        .hint_text("full path of the .p12 or .pfx file")
                        .desired_width(260.0)
                        .font(egui::TextStyle::Monospace),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut draft.password)
                        .password(true)
                        .hint_text("its password")
                        .desired_width(120.0),
                )
                .on_hover_text("Used once to open the file. It is not kept.");
            }
            _ => {}
        }
    });
    ui.horizontal_wrapped(|ui| {
        ui.label(faint("TLS protocols it offers"));
        ui.checkbox(&mut draft.tls12, "TLS 1.2");
        ui.checkbox(&mut draft.tls13, "TLS 1.3");
        if ui
            .add_enabled(
                selected_port.is_some(),
                egui::Button::new("Set certificate and protocols"),
            )
            .on_disabled_hover_text("Select a listener first")
            .on_hover_text("New connections use them at once; open ones stay as they are")
            .clicked()
            && let Some(lp) = selected_port
        {
            match draft.settings() {
                None => feedback::toast(Level::Error, "Tick at least one TLS protocol"),
                Some(settings) => {
                    match net::set_listener_tls(&app.shared, lp, settings, &draft.password) {
                        Ok(()) => {
                            feedback::toast(
                                Level::Success,
                                format!("Listener {lp} has its certificate and TLS protocols"),
                            );
                            // Read back, and with the password gone.
                            draft.of = None;
                        }
                        Err(e) => feedback::toast(Level::Error, e.to_string()),
                    }
                }
            }
        }
    });
    if selected_port.is_some_and(|lp| net::listener_certificate_waits(&app.shared, lp)) {
        ui.label(
            RichText::new(
                "The certificate file of this listener is not open, so TLS to it fails. Give its password and set it again.",
            )
            .size(12.0)
            .color(theme::bad()),
        );
    }
    ui.label(faint("A listener offers TLS 1.2 and 1.3 only."));
    ui.label(faint(
        "The project keeps both, and the path of a certificate file. It never keeps the password: give it again after the project is opened.",
    ));
    ui.data_mut(|d| d.insert_temp(id, draft));
}

/// A listener left port `was`, for port `now` or for good: its redirect and
/// its TLS settings go with it, unless another listener still has the old
/// port.
fn move_redirect(shared: &std::sync::Arc<net::Shared>, was: u16, now: Option<u16>) {
    let used = net::listener_specs(shared).iter().any(|s| s.port == was)
        || shared
            .listen
            .proxy_port
            .load(std::sync::atomic::Ordering::SeqCst)
            == was;
    if used || now == Some(was) {
        return;
    }
    net::move_listener_tls(shared, was, now);
    let mut redirects = shared.listen.redirects.lock();
    if let (Some(target), Some(now)) = (redirects.remove(&was), now) {
        redirects.insert(now, target);
    }
}

/// Where a redirect goes: `host:port`, `host` or `:port`.
fn parse_redirect(text: &str) -> Option<(Option<String>, Option<u16>)> {
    let text = text.trim();
    let whole = !text.contains(':')
        || text.starts_with('[') && text.ends_with(']')
        || text.parse::<std::net::Ipv6Addr>().is_ok();
    if whole {
        return (!text.is_empty()).then(|| (Some(text.to_string()), None));
    }
    if let Some(port) = text.strip_prefix(':') {
        let port = port.parse::<u16>().ok().filter(|p| *p > 0)?;
        return Some((None, Some(port)));
    }
    parse_target(text).map(|(host, port)| (Some(host), Some(port)))
}

/// `host:port` of a redirect target.
pub fn parse_target(text: &str) -> Option<(String, u16)> {
    let (host, port) = text.trim().rsplit_once(':')?;
    let port = port.parse::<u16>().ok().filter(|p| *p > 0)?;
    (!host.is_empty()).then(|| (host.to_string(), port))
}

/// #1038: where the CA export folder is kept, one value for Proxy settings
/// and Discover alike.
pub(crate) fn ca_export_dir_id() -> egui::Id {
    egui::Id::unique("proxy_ca_export_dir")
}

/// #1038: the folder CA exports go to, one value shared by Proxy settings
/// and Discover; the default folder for saves (#1702) until the user types
/// another.
pub(crate) fn ca_folder_field(ui: &mut Ui) -> String {
    let dir_id = ca_export_dir_id();
    let mut dir: String = ui
        .data_mut(|d| d.get_temp(dir_id))
        .unwrap_or_else(|| crate::save_dir::default_dir().display().to_string());
    ui.label(RichText::new("Folder").size(12.0).color(theme::ink_faint()));
    ui.add(
        egui::TextEdit::singleline(&mut dir)
            .desired_width(300.0)
            .font(egui::TextStyle::Monospace),
    );
    ui.data_mut(|d| d.insert_temp(dir_id, dir.clone()));
    dir
}

/// Write one CA export off the UI thread (a stalled network folder must not
/// freeze the window), then toast and log the outcome. Another file of that
/// name is replaced at the second click only; the same certificate again
/// needs no question.
pub(crate) fn export_ca(
    app: &App,
    ctx: &egui::Context,
    dir: &str,
    name: &'static str,
    bytes: Vec<u8>,
) {
    let shared = app.shared.clone();
    let ctx = ctx.clone();
    let dir = dir.to_string();
    webprobe_core::util::spawn_contained("ca-export", move || {
        let path = webprobe_core::ca_export::target(&dir, name);
        let same = std::fs::read(&path).is_ok_and(|old| old == bytes);
        if !same && !crate::export_guard::may_write(&ctx, name, &path.display().to_string()) {
            shared.wake();
            return;
        }
        match webprobe_core::ca_export::write_ca(&dir, name, &bytes) {
            Ok(path) => {
                crate::save_dir::remember(&path);
                let path = crate::save_dir::full_path(&path.display().to_string());
                shared.log(&format!("CA certificate exported to {path}"));
                feedback::toast(Level::Success, format!("CA certificate written to {path}"));
            }
            Err(e) => feedback::toast(Level::Error, e.to_string()),
        }
        shared.wake();
    });
}

/// Burp's "Import / export CA certificate" and "Regenerate CA certificate".
pub fn ca_buttons(app: &mut App, ui: &mut Ui) {
    heading(ui, "CA certificate");
    if let Some(problem) = app.shared.mitm.problem() {
        ui.label(RichText::new(problem).size(12.5).color(theme::warn()));
    }
    ui.label(RichText::new("Each installation has its own CA certificate, used to sign the per-host certificates of intercepted TLS connections.").size(12.5).color(theme::ink_dim()));
    ui.horizontal(|ui| {
        let dir = ca_folder_field(ui);
        if ui.button("Export certificate (PEM)").clicked() {
            export_ca(
                app,
                ui.ctx(),
                &dir,
                webprobe_core::ca_export::PEM_NAME,
                app.shared.mitm.ca_pem().as_bytes().to_vec(),
            );
        }
        if ui.button("Export certificate (DER)").clicked() {
            export_ca(
                app,
                ui.ctx(),
                &dir,
                webprobe_core::ca_export::DER_NAME,
                app.shared.mitm.ca_der().to_vec(),
            );
        }
    });
    ui.horizontal(|ui| {
        if ui.button("Regenerate CA certificate").clicked() {
            match crate::tls::default_ca_dir() {
                Some(d) => match crate::tls::retire_ca(&d) {
                    Ok(backup) => feedback::toast(
                        Level::Success,
                        format!(
                            "A new CA will be created at the next start; the old one is kept as {}",
                            backup.display()
                        ),
                    ),
                    Err(e) => feedback::toast(Level::Error, e),
                },
                None => feedback::toast(Level::Error, "No CA folder is configured"),
            }
        }
    });
    // Burp's "Import certificate and key": an existing CA (PEM or DER
    // certificate, PKCS#8 private key) replaces this installation's CA.
    let imp_id = egui::Id::unique("proxy_ca_import_paths");
    let (mut cert_path, mut key_path): (String, String) =
        ui.data_mut(|d| d.get_temp(imp_id)).unwrap_or_default();
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Certificate")
                .size(12.0)
                .color(theme::ink_faint()),
        );
        crate::file_chooser::path_field(
            ui,
            "ca_import_cert",
            &mut cert_path,
            "ca.pem or ca.der",
            250.0,
            crate::file_chooser::Mode::Open,
        );
        ui.label(
            RichText::new("Private key")
                .size(12.0)
                .color(theme::ink_faint()),
        );
        crate::file_chooser::path_field(
            ui,
            "ca_import_key",
            &mut key_path,
            "key.pem (PKCS#8)",
            250.0,
            crate::file_chooser::Mode::Open,
        );
        let ready = !cert_path.trim().is_empty() && !key_path.trim().is_empty();
        if ui
            .add_enabled(ready, egui::Button::new("Import certificate and key"))
            .clicked()
        {
            let result = (|| {
                let dir = crate::tls::default_ca_dir().ok_or("No CA folder is configured")?;
                let cert = std::fs::read(cert_path.trim())
                    .map_err(|e| format!("{}: {e}", cert_path.trim()))?;
                let key = std::fs::read(key_path.trim())
                    .map_err(|e| format!("{}: {e}", key_path.trim()))?;
                // It checks the pair before it touches the current CA, and keeps
                // that one as a backup.
                crate::tls::import_ca(&dir, &cert, &key)
            })();
            match result {
                Ok((fp, backup)) => feedback::toast(
                    Level::Success,
                    format!(
                        "CA imported ({}…); it is used from the next start{}",
                        &fp[..23.min(fp.len())],
                        backup
                            .map(|b| format!("; the previous CA is kept as {}", b.display()))
                            .unwrap_or_default()
                    ),
                ),
                Err(e) => feedback::toast(Level::Error, format!("Could not import the CA: {e}")),
            }
        }
    });
    ui.data_mut(|d| d.insert_temp(imp_id, (cert_path, key_path)));
    ui.label(RichText::new("Regenerating or importing takes effect when WebProbe is restarted; browsers must then trust the new certificate.").size(12.0).color(theme::ink_faint()));
}

/// Burp's "Response interception rules" (its default rule set, each rule
/// switchable) and "TLS pass through" host list.
pub fn response_rules_and_pass_through(app: &mut App, ui: &mut Ui) {
    heading(ui, "Response interception rules");
    let mut r = app.shared.intercept.response_rules.lock().rules();
    let before = r.clone();
    ui.checkbox(
        &mut r.enabled,
        "Intercept responses based on the following rules",
    );
    ui.add_enabled_ui(r.enabled, |ui| {
        let defaults = crate::intercept_rules::response_defaults;
        rule_table(ui, "resp_rules", &mut r.rules, &Kind::RESPONSE, defaults);
    });
    if r != before {
        *app.shared.intercept.response_rules.lock() =
            crate::net::CompiledResponseInterceptRules::new(r);
    }
    ui.add_space(8.0);
    heading(ui, "Response modification rules");
    ui.label(
        RichText::new("Automatically modify HTML responses on their way to the browser.")
            .size(12.5)
            .color(theme::ink_dim()),
    );
    {
        let before = crate::net::response_modification(&app.shared);
        let mut m = before;
        ui.checkbox(
            &mut m.unhide_hidden_form_fields,
            "Unhide hidden form fields",
        );
        ui.indent("response_mod_highlight", |ui| {
            ui.add_enabled(
                m.unhide_hidden_form_fields,
                egui::Checkbox::new(
                    &mut m.highlight_unhidden_fields,
                    "Prominently highlight unhidden fields",
                ),
            );
        });
        ui.checkbox(
            &mut m.enable_disabled_form_fields,
            "Enable disabled form fields",
        );
        ui.checkbox(
            &mut m.remove_input_field_length_limits,
            "Remove input field length limits",
        );
        ui.checkbox(
            &mut m.remove_javascript_form_validation,
            "Remove JavaScript form validation",
        );
        ui.checkbox(&mut m.remove_all_javascript, "Remove all JavaScript");
        ui.checkbox(&mut m.remove_object_tags, "Remove <object> tags");
        ui.checkbox(
            &mut m.convert_https_links_to_http,
            "Convert HTTPS links to HTTP",
        );
        ui.checkbox(
            &mut m.remove_secure_flag_from_cookies,
            "Remove secure flag from cookies",
        );
        if m != before {
            crate::net::set_response_modification(&app.shared, m);
        }
    }
    ui.add_space(8.0);
    heading(ui, "Miscellaneous");
    {
        let before = crate::net::incoming_request_edits(&app.shared);
        let mut m = before;
        ui.checkbox(
            &mut m.strip_proxy_headers,
            "Strip Proxy-* headers in incoming requests",
        );
        ui.checkbox(
            &mut m.remove_unsupported_encodings,
            "Remove unsupported encodings from Accept-Encoding headers in incoming requests",
        );
        ui.checkbox(
            &mut m.suppress_error_messages,
            "Suppress WebProbe error messages in browser",
        );
        ui.checkbox(
            &mut m.connection_close_on_responses,
            "Set response header \"Connection: close\"",
        );
        ui.checkbox(
            &mut m.disable_logging,
            "Don't send items to Proxy history or live tasks",
        );
        ui.checkbox(
            &mut m.disable_out_of_scope_logging,
            "Don't send items to Proxy history or live tasks, if out of scope",
        );
        ui.checkbox(
            &mut m.tool_requests_in_history,
            "Add scanner and crawler requests to HTTP history",
        )
        .on_hover_text(
            "Each request the Scanner and its crawl send is also listed in Proxy > HTTP history, with Scanner or Crawler in the Source column. A scan sends many requests: the history and the project file grow with them. The Logger lists the requests either way.",
        );
        ui.checkbox(
            &mut m.http10_to_server,
            "Use HTTP/1.0 in requests to server",
        );
        ui.checkbox(
            &mut m.http10_to_client,
            "Use HTTP/1.0 in responses to client",
        );
        ui.checkbox(&mut m.unpack_requests, "Unpack compressed requests");
        ui.checkbox(
            &mut m.intercept_requests,
            "Intercept requests based on the request interception rules",
        )
        .on_hover_text(
            "Off, no request is held while interception is on; responses follow their own rules.",
        );
        ui.checkbox(
            &mut m.update_request_length,
            "Automatically update Content-Length header when the request is edited",
        );
        ui.checkbox(
            &mut m.fix_request_newlines,
            "Automatically fix missing or superfluous new lines at end of request",
        );
        ui.checkbox(
            &mut m.update_response_length,
            "Automatically update Content-Length header when the response is edited",
        );
        ui.checkbox(&mut m.unpack_responses, "Unpack compressed responses");
        ui.checkbox(
            &mut m.set_connection_header_on_requests,
            "Set \"Connection\" header on incoming requests when using HTTP/1",
        )
        .on_hover_text(
            "Off, the request goes to the server with the Connection header the client sent.",
        );
        ui.checkbox(&mut m.disable_web_interface, "Disable web interface at http://webprobe")
            .on_hover_text("The proxy stops answering http://webprobe itself: the setup page, the CA certificate download, the show-in-browser links and the embedded browser's start page stop working.");
        ui.checkbox(&mut m.use_http1_keep_alive, "Use HTTP/1 keep-alive")
            .on_hover_text(
                "Keep the browser's connection and the proxy's connections to servers open between requests. This is the Proxy's own switch; the other tools follow Network > HTTP > HTTP/1 keep-alive.",
            );
        if m != before {
            crate::net::set_incoming_request_edits(&app.shared, m);
        }
    }
    ui.add_space(8.0);
    heading(ui, "TLS pass through");
    {
        let mut m = crate::net::incoming_request_edits(&app.shared);
        if ui
            .checkbox(
                &mut m.tls_pass_through_auto_add,
                "Automatically add entries on client TLS negotiation failure",
            )
            .changed()
        {
            crate::net::set_incoming_request_edits(&app.shared, m);
        }
        let not_logged = m.disable_out_of_scope_logging;
        let mut on = m.tls_pass_through_out_of_scope && not_logged;
        let changed = ui
            .add_enabled(
                not_logged,
                egui::Checkbox::new(&mut on, "Apply to out-of-scope items"),
            )
            .on_hover_text(
                "Hosts that can hold nothing in scope are tunnelled, not decrypted. A scope rule that is not a whole URL can match any host, so with one nothing is tunnelled.",
            )
            .on_disabled_hover_text(
                "Needs \"Don't send items to Proxy history or live tasks, if out of scope\".",
            )
            .changed();
        if changed {
            m.tls_pass_through_out_of_scope = on;
            crate::net::set_incoming_request_edits(&app.shared, m);
        }
    }
    ui.label(RichText::new("TLS connections to these hosts are tunnelled without interception. One per line: a host, *.example.com for its subdomains, or an address range such as 10.1.0.0/16. Add :8443 or :8000-8099 for those ports alone; without it every port is meant. A range is compared with the address the client asks for; a name is not resolved.").size(12.5).color(theme::ink_dim()));
    let fields = |ui: &mut Ui, hosts: &mut Vec<String>| {
        crate::tools::lines_field(ui, "tls_pass_through_text", hosts, |text| {
            egui::TextEdit::multiline(text)
                .desired_rows(3)
                .desired_width(420.0)
                .hint_text("*.bank.example\nshop.example:8443\n10.1.0.0/16")
        });
    };
    let shared = app.shared.clone();
    let saved = shared.egress.tls_bypass.lock().clone();
    let unread = crate::net::tls_pass::unreadable(&saved).join(", ");
    if !unread.is_empty() {
        ui.label(
            RichText::new(format!("Not understood, tunnels nothing: {unread}"))
                .size(12.5)
                .color(theme::warn()),
        );
    }
    settled(ui, "tls_pass_through", &saved, fields, move |hosts| {
        *shared.egress.tls_bypass.lock() = hosts;
    });
}

/// Burp's "Request interception rules" table with Add / Remove / Up / Down.
pub fn intercept_rules_table(app: &mut App, ui: &mut Ui) {
    heading(ui, "Request interception rules");
    ui.label(RichText::new("Use these settings to control which requests are stalled for viewing and editing in the Intercept tab.").size(12.5).color(theme::ink_dim()));
    let mut rules = app.shared.intercept.rules.lock().rules().to_vec();
    let before = rules.clone();
    let defaults = crate::intercept_rules::defaults;
    rule_table(ui, "intercept_rules", &mut rules, &Kind::REQUEST, defaults);
    if rules != before {
        *app.shared.intercept.rules.lock() =
            crate::intercept_rules::CompiledInterceptRules::new(rules);
    }
}

/// An interception rule table, editable: for requests or for responses.
fn rule_table(
    ui: &mut Ui,
    name: &'static str,
    rules: &mut Vec<InterceptRule>,
    kinds: &[Kind],
    defaults: fn() -> Vec<InterceptRule>,
) {
    let sel_id = egui::Id::unique((name, "selected"));
    let mut selected: Option<usize> = ui.data_mut(|d| d.get_temp(sel_id)).unwrap_or(None);
    let mut menu = RowMenu::new(name);
    egui::Grid::new(name)
        .striped(crate::ui_prefs::striped())
        .num_columns(6)
        .spacing([10.0, 3.0])
        .show(ui, |ui| {
            for head in [
                "",
                "Enabled",
                "Operator",
                "Match type",
                "Relationship",
                "Condition",
            ] {
                ui.label(RichText::new(head).size(12.0).color(theme::ink_faint()));
            }
            ui.end_row();
            let first_enabled = rules.iter().position(|r| r.enabled);
            for (i, rule) in rules.iter_mut().enumerate() {
                if ui.radio(selected == Some(i), "").clicked() {
                    selected = Some(i);
                }
                ui.checkbox(&mut rule.enabled, "");
                // The first enabled row has no operator, as in Burp.
                if Some(i) == first_enabled {
                    ui.label("");
                } else {
                    egui::ComboBox::from_id_salt(("op", i))
                        .selected_text(if rule.operator == Operator::And {
                            "And"
                        } else {
                            "Or"
                        })
                        .width(54.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut rule.operator, Operator::And, "And");
                            ui.selectable_value(&mut rule.operator, Operator::Or, "Or");
                        });
                }
                egui::ComboBox::from_id_salt(("kind", i))
                    .selected_text(rule.kind.match_type())
                    .width(150.0)
                    .show_ui(ui, |ui| {
                        for &k in kinds {
                            ui.selectable_value(&mut rule.kind, k, k.label());
                        }
                    });
                egui::ComboBox::from_id_salt(("rel", i))
                    .selected_text(rule.kind.relationship(rule.negate))
                    .width(190.0)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut rule.negate, false, rule.kind.relationship(false));
                        ui.selectable_value(&mut rule.negate, true, rule.kind.relationship(true));
                    });
                if rule.kind.takes_condition() {
                    let unusable = !rule.condition_is_valid();
                    let hint = if rule.kind == Kind::IpAddress {
                        "10.0.0.0/8 or 192.168.1-5.0-255"
                    } else {
                        ""
                    };
                    let edit = ui.add(
                        egui::TextEdit::singleline(&mut rule.condition)
                            .desired_width(330.0)
                            .hint_text(hint)
                            .text_color_opt(unusable.then(theme::bad))
                            .font(egui::TextStyle::Monospace),
                    );
                    if unusable {
                        edit.on_hover_text("This condition cannot be read, so it matches nothing");
                    }
                } else {
                    ui.label("");
                }
                menu.row(ui, i, || {
                    let relationship = rule.kind.relationship(rule.negate);
                    [rule.kind.match_type(), relationship, &rule.condition].join("\t")
                });
                ui.end_row();
            }
        });
    if let Some(chosen) = menu.show(ui, rules.len(), RowAct::RULES) {
        selected = chosen.apply(rules, |r| r.enabled = !r.enabled);
    }
    ui.horizontal(|ui| {
        if ui.button("Add").clicked() {
            rules.push(InterceptRule {
                enabled: true,
                operator: Operator::And,
                kind: Kind::Url,
                negate: false,
                condition: String::new(),
            });
            selected = Some(rules.len() - 1);
        }
        let sel = selected.filter(|i| *i < rules.len());
        if ui
            .add_enabled(sel.is_some(), egui::Button::new("Remove"))
            .clicked()
            && let Some(i) = sel
        {
            rules.remove(i);
            selected = None;
        }
        if ui
            .add_enabled(sel.is_some_and(|i| i > 0), egui::Button::new("Up"))
            .clicked()
            && let Some(i) = sel
        {
            rules.swap(i, i - 1);
            selected = Some(i - 1);
        }
        if ui
            .add_enabled(
                sel.is_some_and(|i| i + 1 < rules.len()),
                egui::Button::new("Down"),
            )
            .clicked()
            && let Some(i) = sel
        {
            rules.swap(i, i + 1);
            selected = Some(i + 1);
        }
        if ui.button("Restore defaults").clicked() {
            *rules = defaults();
            selected = None;
        }
    });
    ui.data_mut(|d| d.insert_temp(sel_id, selected));
}

/// Burp's project option `http.http2.enable_http2` (Zps6): the protocol the
/// proxy and the tools speak to servers, and the Hidden HTTP/2 check's gate.
pub fn http2_setting(app: &mut App, ui: &mut Ui) {
    heading(ui, "HTTP/2");
    let mut on = webprobe_core::scan_config::http_options(&app.shared).http2_enabled;
    if ui
        .checkbox(&mut on, "Default to HTTP/2 if the server supports it")
        .on_hover_text(
            "Burp's project setting (project_options.http.http2.enable_http2). \
             With it off, requests go to servers over HTTP/1.1, also where the \
             server offers HTTP/3, unless a Repeater tab or an extension asks \
             for another protocol. The Hidden HTTP/2 check does not run.",
        )
        .changed()
    {
        let mut http = webprobe_core::scan_config::http_options(&app.shared);
        http.http2_enabled = on;
        webprobe_core::scan_config::apply_http_options(&app.shared, &http);
    }
    ui.add_space(10.0);
    heading(ui, "HTTP/3");
    let mut h3 = app
        .shared
        .conn
        .http3
        .load(std::sync::atomic::Ordering::SeqCst);
    if ui
        .checkbox(
            &mut h3,
            "Use HTTP/3 for servers that advertise it (Alt-Svc)",
        )
        .on_hover_text(
            "WebProbe only; Burp has no HTTP/3. HTTPS requests on a direct route go over \
             QUIC to servers whose Alt-Svc header offered h3, and fall back to HTTP/2 or \
             HTTP/1.1 when that fails. Off by default; WEBPROBE_H3=1 turns it on at start.",
        )
        .changed()
    {
        app.shared
            .conn
            .http3
            .store(h3, std::sync::atomic::Ordering::SeqCst);
    }
    ui.add_space(10.0);
    heading(ui, "HTTP/1");
    let mut keep = webprobe_core::scan_config::http_options(&app.shared).keep_alive;
    if ui
        .checkbox(&mut keep, "Use keep-alive for HTTP/1 if the server supports it")
        .on_hover_text(
            "Burp's project setting (project_options.http.http1.enable_keep_alive, off by default).              With it on, Repeater, Intruder and the scanner reuse a connection for the next request              to the same host instead of opening one per request.",
        )
        .changed()
    {
        let mut http = webprobe_core::scan_config::http_options(&app.shared);
        http.keep_alive = keep;
        webprobe_core::scan_config::apply_http_options(&app.shared, &http);
    }
    ui.add_space(10.0);
}

/// Settings > Network > HTTP > Allowed redirect types (`http.redirections`).
pub fn redirections_setting(app: &mut App, ui: &mut Ui) {
    heading(ui, "Redirections");
    ui.label(
        RichText::new(
            "The types of redirection the tools understand when they follow redirections.",
        )
        .size(12.5)
        .color(theme::ink_dim()),
    );
    {
        let before = crate::net::redirections(&app.shared);
        let mut r = before;
        ui.checkbox(
            &mut r.understand_3xx_status_code,
            "3xx status code with Location header",
        );
        ui.checkbox(&mut r.understand_refresh_header, "Refresh header");
        ui.checkbox(&mut r.understand_meta_refresh_tag, "Meta refresh tag");
        ui.checkbox(&mut r.understand_javascript_driven, "JavaScript-driven");
        ui.checkbox(
            &mut r.understand_any_status_code_with_location_header,
            "Any status code with Location header",
        );
        if r != before {
            crate::net::set_redirections(&app.shared, r);
        }
    }
}

/// Burp's Settings > Network > HTTP > Streaming responses (Zrgt): the URL
/// prefixes whose responses stream, the text/event-stream rule, and how the
/// stored copy is kept. Streaming responses pass straight through the Proxy.
pub fn streaming_responses(app: &mut App, ui: &mut Ui) {
    ui.label(
        RichText::new("Streaming responses")
            .color(theme::ink())
            .size(14.0)
            .strong(),
    );
    ui.add_space(4.0);
    ui.label(
        RichText::new("Use these settings to specify which URLs return \"streaming\" responses, which do not terminate. The Proxy passes these responses straight through to the client as data is received (response interception, match and replace and extension response handlers do not apply). Repeater updates the response as data arrives. Other tools ignore streaming responses and close the connection.")
            .size(12.0)
            .color(theme::ink_dim()),
    );
    let fields = |ui: &mut Ui, s: &mut webprobe_core::streaming::StreamSettings| {
        let mut text = s.urls.join("\n");
        ui.label(
            RichText::new("Streaming URL prefixes (one per line):")
                .size(12.5)
                .color(theme::ink()),
        );
        if ui
            .add(
                egui::TextEdit::multiline(&mut text)
                    .desired_rows(3)
                    .desired_width(520.0)
                    .hint_text("https://example.com/events"),
            )
            .changed()
        {
            // Lines as typed (a blank one is ignored by the rule but kept so
            // Enter starts a new line).
            s.urls = text
                .split('\n')
                .map(|l| l.trim_end_matches('\r').to_string())
                .collect();
            if s.urls.iter().all(String::is_empty) {
                s.urls.clear();
            }
        }
        ui.checkbox(
            &mut s.event_stream,
            "Treat responses with the text/event-stream MIME type as streaming",
        );
        ui.checkbox(
            &mut s.store,
            "Store streaming responses (may result in large temp files)",
        );
        ui.add_enabled(
            s.store,
            egui::Checkbox::new(
                &mut s.strip_chunked,
                "Strip chunked encoding metadata in streaming responses",
            ),
        );
    };
    let shared = app.shared.clone();
    let before = shared.streaming().lock().clone();
    settled(
        ui,
        "streaming_responses",
        &before.clone(),
        fields,
        move |s| {
            // Only what was edited here: the page works on a copy, and the
            // settings may have changed since it was taken.
            shared.streaming().lock().apply_edit(&before, &s);
        },
    );
}

/// Burp's "WebSocket match and replace rules" (Zcgm): enabled, type
/// (client to server / server to client), match, replace, regex, comment;
/// Add / Edit / Remove / Up / Down; "Only apply to in-scope items".
/// The WebSocket rules table's columns, Burp's order; the last one holds
/// the row actions.
pub(crate) const WS_RULE_COLUMNS: [&str; 7] = [
    "Enabled",
    "Direction",
    "Match",
    "Replace",
    "Type",
    "Comment",
    "",
];

pub fn ws_match_replace(app: &mut App, ui: &mut Ui) {
    use webprobe_core::ws_rules::WsRule;
    heading(ui, "WebSocket match and replace rules");
    ui.label(RichText::new("Use these settings to automatically replace parts of WebSocket messages passing through the Proxy.").size(12.0).color(theme::ink_dim()));
    let mut in_scope = app
        .shared
        .ws
        .rules_in_scope_only
        .load(std::sync::atomic::Ordering::SeqCst);
    if ui
        .checkbox(&mut in_scope, "Only apply to in-scope items")
        .changed()
    {
        app.shared
            .ws
            .rules_in_scope_only
            .store(in_scope, std::sync::atomic::Ordering::SeqCst);
    }
    let (saved, valid) = {
        let held = app.shared.ws.rules.lock();
        let valid: Vec<bool> = (0..held.rules().len())
            .map(|i| held.pattern_is_valid(i))
            .collect();
        (held.rules().to_vec(), valid)
    };
    let fields = |ui: &mut Ui, rules: &mut Vec<WsRule>| {
        let mut action: Option<(usize, i32)> = None;
        let edit_id = egui::Id::unique("ws_mr_edit");
        let mut editing: Option<(usize, WsRule)> = ui.data(|d| d.get_temp(edit_id)).flatten();
        let mut menu = RowMenu::new("ws_mr_rules");
        egui::Grid::new("ws_mr_rules")
            .striped(crate::ui_prefs::striped())
            .num_columns(7)
            .spacing([8.0, 3.0])
            .show(ui, |ui| {
                // #941: Burp's columns: Enabled, Direction, Match, Replace,
                // Type (Literal / Regex), Comment. Rows edit in place.
                for h in WS_RULE_COLUMNS {
                    ui.label(RichText::new(h).size(12.0).color(theme::ink_faint()));
                }
                ui.end_row();
                for (i, r) in rules.iter_mut().enumerate() {
                    ui.checkbox(&mut r.enabled, "");
                    let mut kind = r.rule_type.clone();
                    egui::ComboBox::from_id_salt(("ws_mr_type", i))
                        .selected_text(r.type_label())
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut kind,
                                "client_to_server".to_string(),
                                "Client to server",
                            );
                            ui.selectable_value(
                                &mut kind,
                                "server_to_client".to_string(),
                                "Server to client",
                            );
                            ui.selectable_value(&mut kind, "both".to_string(), "Both directions");
                        });
                    r.rule_type = kind;
                    ui.add(egui::TextEdit::singleline(&mut r.string_match).desired_width(160.0));
                    ui.add(egui::TextEdit::singleline(&mut r.string_replace).desired_width(160.0));
                    ui.horizontal(|ui| {
                        egui::ComboBox::from_id_salt(("ws_mr_match_type", i))
                            .selected_text(if r.is_simple_match {
                                "Literal"
                            } else {
                                "Regex"
                            })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut r.is_simple_match, true, "Literal");
                                ui.selectable_value(&mut r.is_simple_match, false, "Regex");
                            });
                        if !valid.get(i).copied().unwrap_or(true) {
                            invalid_regex(ui);
                        }
                    });
                    ui.add(egui::TextEdit::singleline(&mut r.comment).desired_width(140.0));
                    ui.horizontal(|ui| {
                        // #941 review: Burp's Edit opens the rule in a dialog.
                        if ui.small_button("Edit").clicked() {
                            editing = Some((i, r.clone()));
                        }
                        if ui.small_button("Up").clicked() {
                            action = Some((i, -1));
                        }
                        if ui.small_button("Down").clicked() {
                            action = Some((i, 1));
                        }
                        if ui.small_button("Remove").clicked() {
                            action = Some((i, 0));
                        }
                    });
                    menu.row(ui, i, || {
                        [&*r.string_match, &r.string_replace, &r.comment].join("\t")
                    });
                    ui.end_row();
                }
            });
        if let Some(chosen) = menu.show(ui, rules.len(), RowAct::RULES) {
            chosen.apply(rules, |r| r.enabled = !r.enabled);
            // The open dialog names its rule by place.
            if chosen.act != RowAct::Toggle {
                editing = None;
            }
        }
        if ui
            .button("Add")
            .on_hover_text("Add a new match/replace rule, switched off until you tick it")
            .clicked()
        {
            rules.push(WsRule::new(false, "", ""));
        }
        if let Some((i, rule)) = editing.take() {
            match ws_rule_dialog(ui.ctx(), rule) {
                WsEdit::Open(rule) => editing = Some((i, rule)),
                WsEdit::Ok(rule) => {
                    if let Some(slot) = rules.get_mut(i) {
                        *slot = rule;
                    }
                }
                WsEdit::Cancel => {}
            }
        }
        ui.data_mut(|d| d.insert_temp(edit_id, editing.clone()));
        if let Some((i, d)) = action {
            match d {
                0 => {
                    rules.remove(i);
                    ui.data_mut(|d| d.insert_temp::<Option<(usize, WsRule)>>(edit_id, None));
                }
                -1 if i > 0 => rules.swap(i, i - 1),
                1 if i + 1 < rules.len() => rules.swap(i, i + 1),
                _ => {}
            }
        }
    };
    let shared = app.shared.clone();
    settled(ui, "ws_match_replace", &saved, fields, move |rules| {
        *shared.ws.rules.lock() = webprobe_core::ws_rules::CompiledWsRules::new(rules);
    });
}

/// Next to a rule whose regex does not compile: it changes no message.
fn invalid_regex(ui: &mut Ui) {
    ui.label(
        RichText::new("invalid regex")
            .size(12.0)
            .color(theme::bad()),
    )
    .on_hover_text("The rule does not apply until its match is a valid regular expression.");
}

/// What the WebSocket rule dialog did this frame.
pub(crate) enum WsEdit {
    Open(webprobe_core::ws_rules::WsRule),
    Ok(webprobe_core::ws_rules::WsRule),
    Cancel,
}

/// #941: Burp's "Edit WebSocket match/replace rule" dialog for one rule.
pub(crate) fn ws_rule_dialog(
    ctx: &egui::Context,
    mut rule: webprobe_core::ws_rules::WsRule,
) -> WsEdit {
    let mut out = None;
    let mut open = true;
    let valid = rule.pattern_is_valid();
    crate::dialog::window("Edit WebSocket match/replace rule")
        .id(egui::Id::unique("ws_mr_edit_window"))
        .resizable(false)
        .show_dialog(ctx, &mut open, |ui| {
            egui::Grid::new("ws_mr_edit_grid")
                .num_columns(2)
                .spacing([8.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Enabled:");
                    ui.checkbox(&mut rule.enabled, "");
                    ui.end_row();
                    ui.label("Direction:");
                    egui::ComboBox::from_id_salt("ws_mr_edit_dir")
                        .selected_text(rule.type_label())
                        .show_ui(ui, |ui| {
                            for (v, l) in [
                                ("client_to_server", "Client to server"),
                                ("server_to_client", "Server to client"),
                                ("both", "Both directions"),
                            ] {
                                ui.selectable_value(&mut rule.rule_type, v.to_string(), l);
                            }
                        });
                    ui.end_row();
                    ui.label("Match:");
                    ui.add(egui::TextEdit::singleline(&mut rule.string_match).desired_width(260.0));
                    ui.end_row();
                    ui.label("Replace:");
                    ui.add(
                        egui::TextEdit::singleline(&mut rule.string_replace).desired_width(260.0),
                    );
                    ui.end_row();
                    ui.label("Type:");
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut rule.is_simple_match, true, "Literal");
                        ui.radio_value(&mut rule.is_simple_match, false, "Regex");
                        if !valid {
                            invalid_regex(ui);
                        }
                    });
                    ui.end_row();
                    ui.label("Comment:");
                    ui.add(egui::TextEdit::singleline(&mut rule.comment).desired_width(260.0));
                    ui.end_row();
                });
            ui.horizontal(|ui| {
                if ui.add_enabled(valid, egui::Button::new("OK")).clicked() {
                    out = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    out = Some(false);
                }
            });
        });
    match out {
        Some(true) => WsEdit::Ok(rule),
        Some(false) => WsEdit::Cancel,
        None if !open => WsEdit::Cancel,
        None => WsEdit::Open(rule),
    }
}

#[cfg(test)]
mod ws_rule_column_tests {
    /// #941 review: the WebSocket rules table uses Burp's column names.
    #[test]
    fn websocket_rule_columns_follow_burp() {
        assert_eq!(
            super::WS_RULE_COLUMNS[..6],
            [
                "Enabled",
                "Direction",
                "Match",
                "Replace",
                "Type",
                "Comment"
            ]
        );
    }

    /// #941 review: Edit opens the rule in a dialog that keeps it until
    /// OK or Cancel.
    #[test]
    fn the_edit_dialog_keeps_the_rule_until_closed() {
        let ctx = egui::Context::default();
        let rule = webprobe_core::ws_rules::WsRule::new(true, "a", "b");
        let mut seen = None;
        ctx.run_ui(egui::RawInput::default(), |ui| {
            seen = Some(super::ws_rule_dialog(ui.ctx(), rule.clone()));
        })
        .drop_without_applying_deltas();
        assert!(matches!(seen, Some(super::WsEdit::Open(r)) if r == rule));
    }

    /// #1698: Escape is Cancel.
    #[test]
    fn escape_cancels_the_edit_dialog() {
        let ctx = egui::Context::default();
        let rule = webprobe_core::ws_rules::WsRule::new(true, "a", "b");
        let mut last = None;
        crate::dialog::testing::frames_then_escape(&ctx, |ui| {
            if !matches!(last, Some(super::WsEdit::Cancel)) {
                last = Some(super::ws_rule_dialog(ui.ctx(), rule.clone()));
            }
        });
        assert!(matches!(last, Some(super::WsEdit::Cancel)));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_redirect_is_typed_with_a_host_a_port_or_both() {
        let host = |h: &str| Some(h.to_string());
        for (text, parsed) in [
            (" app.test:443 ", Some((host("app.test"), Some(443)))),
            ("app.test", Some((host("app.test"), None))),
            (":8443", Some((None, Some(8443)))),
            ("[::1]:80", Some((host("[::1]"), Some(80)))),
            ("[::1]", Some((host("[::1]"), None))),
            ("::1", Some((host("::1"), None))),
            ("", None),
            (":", None),
            (":0", None),
            ("app.test:", None),
            ("app.test:70000", None),
        ] {
            assert_eq!(super::parse_redirect(text), parsed, "{text}");
        }
    }

    /// #1883: the redirect of a listener that moves goes with it, and that of
    /// a removed one goes away.
    #[test]
    fn a_redirect_follows_its_listener() {
        let shared = crate::net::Shared::in_memory();
        let target = crate::net::Redirect {
            host: Some("app.test".into()),
            port: Some(443),
            force_tls: true,
        };
        shared
            .listen
            .redirects
            .lock()
            .insert(18_081, target.clone());
        super::move_redirect(&shared, 18_081, Some(18_081));
        assert!(shared.listen.redirects.lock().contains_key(&18_081));
        super::move_redirect(&shared, 18_081, Some(18_082));
        assert_eq!(shared.listen.redirects.lock().get(&18_082), Some(&target));
        assert_eq!(shared.listen.redirects.lock().len(), 1);
        super::move_redirect(&shared, 18_082, None);
        assert!(shared.listen.redirects.lock().is_empty());
    }

    /// #2157: what the form holds is what is set, and what is set is shown.
    #[test]
    fn the_tls_form_of_a_listener_gives_back_what_it_was_filled_from() {
        use crate::net::{CertificateMode, ListenerTls};
        use webprobe_core::tls::ListenerProtocol::{Tls12, Tls13};
        let host = "app.test".to_string();
        let file = "/keys/app.p12".to_string();
        for (certificate, protocols, cells) in [
            (CertificateMode::PerHost, vec![], ("Per-host", "Default")),
            (
                CertificateMode::SelfSigned,
                vec![Tls13],
                ("Self-signed", "TLS 1.3"),
            ),
            (
                CertificateMode::FixedHost { host },
                vec![Tls12],
                ("app.test", "TLS 1.2"),
            ),
            (
                CertificateMode::Custom { file },
                vec![],
                ("File", "Default"),
            ),
        ] {
            let tls = ListenerTls {
                certificate,
                protocols,
            };
            let draft = super::TlsDraft::of(Some(8080), &tls);
            assert_eq!(draft.settings().as_ref(), Some(&tls));
            assert!(draft.password.is_empty());
            let shown = (
                super::certificate_cell(&tls, false),
                super::protocols_cell(&tls),
            );
            assert_eq!((shown.0.as_str(), shown.1.as_str()), cells);
        }
        // No protocol ticked is no setting; a file that waits says so.
        let mut none = super::TlsDraft::of(None, &ListenerTls::default());
        (none.tls12, none.tls13) = (false, false);
        assert_eq!(none.settings(), None);
        let file = CertificateMode::Custom {
            file: "/a.p12".into(),
        };
        let waits = ListenerTls {
            certificate: file,
            protocols: vec![],
        };
        assert_eq!(super::certificate_cell(&waits, true), "File, not open");
    }

    /// #2157: the project keeps the TLS settings of a listener. A certificate
    /// file comes back without its password and waits.
    #[test]
    fn the_tls_settings_of_a_listener_are_saved_with_the_project() {
        use crate::net::{CertificateMode, ListenerTls};
        let mut app = crate::App::new(crate::net::Shared::in_memory());
        let fixed = ListenerTls {
            certificate: CertificateMode::FixedHost {
                host: "app.test".into(),
            },
            protocols: vec![webprobe_core::tls::ListenerProtocol::Tls13],
        };
        crate::net::set_listener_tls(&app.shared, 18_093, fixed.clone(), "").unwrap();
        let mut data = crate::project_io::project_snapshot(&mut app);
        assert_eq!(data.proxy.listener_tls, [(18_093, fixed.clone())]);
        let file = ListenerTls {
            certificate: CertificateMode::Custom {
                file: "/nowhere/app.p12".into(),
            },
            protocols: Vec::new(),
        };
        data.proxy.listener_tls.push((18_094, file.clone()));
        // An older project has no such list.
        let mut json = serde_json::to_value(&data.proxy).unwrap();
        json.as_object_mut().unwrap().remove("listener_tls");
        let old: webprobe_core::project::ProjectProxy = serde_json::from_value(json).unwrap();
        assert!(old.listener_tls.is_empty());

        let mut other = crate::App::new(crate::net::Shared::in_memory());
        crate::project_io::apply_project(&mut other, &data, true);
        assert_eq!(
            crate::net::listeners_tls(&other.shared),
            [(18_093, fixed), (18_094, file)]
        );
        assert!(!crate::net::listener_certificate_waits(
            &other.shared,
            18_093
        ));
        assert!(crate::net::listener_certificate_waits(
            &other.shared,
            18_094
        ));
    }

    /// #2157: the TLS settings of a listener that moves go with it.
    #[test]
    fn the_tls_settings_follow_their_listener() {
        let shared = crate::net::Shared::in_memory();
        let tls = crate::net::ListenerTls {
            certificate: crate::net::CertificateMode::SelfSigned,
            protocols: Vec::new(),
        };
        crate::net::set_listener_tls(&shared, 18_091, tls.clone(), "").unwrap();
        super::move_redirect(&shared, 18_091, Some(18_092));
        assert_eq!(crate::net::listeners_tls(&shared), [(18_092, tls)]);
        super::move_redirect(&shared, 18_092, None);
        assert!(crate::net::listeners_tls(&shared).is_empty());
    }

    #[test]
    fn redirect_targets_need_a_host_and_a_port() {
        assert_eq!(
            super::parse_target(" 127.0.0.1:3001 "),
            Some(("127.0.0.1".to_string(), 3001))
        );
        assert_eq!(
            super::parse_target("app.test:443"),
            Some(("app.test".to_string(), 443))
        );
        for bad in ["app.test", ":80", "app.test:0", "app.test:port", ""] {
            assert_eq!(super::parse_target(bad), None, "{bad}");
        }
    }
}

#[cfg(test)]
mod ca_export_tests {
    use super::*;

    /// #1038 review: the folder typed on one screen is the one the other
    /// reads: both go through `ca_folder_field` and its one id.
    #[test]
    fn the_ca_folder_is_one_value_for_both_screens() {
        let ctx = egui::Context::default();
        ctx.data_mut(|d| d.insert_temp(ca_export_dir_id(), "/chosen".to_string()));
        let mut seen = Vec::new();
        ctx.run_ui(Default::default(), |ui| {
            // Discover's row, then the Proxy settings row, in one frame.
            ui.horizontal(|ui| seen.push(ca_folder_field(ui)));
            ui.horizontal(|ui| seen.push(ca_folder_field(ui)));
        })
        .drop_without_applying_deltas();
        assert_eq!(seen, ["/chosen", "/chosen"]);
    }
}
