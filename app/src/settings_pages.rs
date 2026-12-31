//! The settings pages for Burp's Network (DNS, TLS, HTTP), Message editor,
//! Side panel, Suite and Automatic backup settings. Every control here
//! changes what WebProbe does; Burp's controls with nothing behind them are
//! left out.

use std::sync::Arc;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::burp_config::{ApiConfig, api_state};
use webprobe_core::dns;
use webprobe_core::inspector::Section;
use webprobe_core::tls::{self, CustomCa};

use crate::App;
use crate::feedback::{Level, toast};
use crate::theme;
use crate::tools::hint;
use crate::ui_prefs::{self, CHARSET_AUTO, CHARSET_DEFAULT, CHARSET_RAW, EditorView};

fn title(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).strong().size(15.0).color(theme::ink()));
    ui.add_space(4.0);
}

fn section(ui: &mut Ui, text: &str) {
    ui.add_space(8.0);
    ui.label(RichText::new(text).strong().size(13.0).color(theme::ink()));
}

// ---- Network ----

pub fn dns_page(ui: &mut Ui) {
    title(ui, "DNS");
    section(ui, "DNS resolution");
    let mut policy = dns::lookup_policy();
    let before = policy;
    for (value, label) in [
        (
            dns::LookupPolicy::SystemDefault,
            "Use system's default behavior",
        ),
        (dns::LookupPolicy::PreferIpv4, "Prefer IPv4"),
        (dns::LookupPolicy::PreferIpv6, "Prefer IPv6"),
    ] {
        ui.radio_value(&mut policy, value, label);
    }
    if policy != before {
        dns::set_lookup_policy(policy);
    }
    if ui.button("Clear DNS cache").clicked() {
        let n = dns::clear_cache();
        toast(
            Level::Success,
            webprobe_core::util::plurals(format!("Cleared {n} cached lookup(s)")),
        );
    }
    ui.add_space(10.0);
    crate::tools::hostname_resolution(ui);
}

/// A CA certificate from a PEM or DER file. Only certificate blocks are
/// kept: a file that also holds a private key must not carry it into the
/// project.
fn custom_ca_from(bytes: &[u8]) -> Option<CustomCa> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let pem = match std::str::from_utf8(bytes) {
        Ok(text) if text.contains(BEGIN) => {
            let mut out = String::new();
            let mut rest = text;
            while let Some(start) = rest.find(BEGIN) {
                let end = start + rest[start..].find(END)? + END.len();
                out.push_str(&rest[start..end]);
                out.push('\n');
                rest = &rest[end..];
            }
            out
        }
        _ => tls::pem_armor(bytes, "CERTIFICATE"),
    };
    let (name, _) = tls::describe_certificate(&pem)?;
    tls::upstream_roots(Some(&pem)).ok()?;
    Some(CustomCa { name, pem })
}

/// Read and add the CA certificate in the file at `path`.
fn add_custom_ca(app: &mut App, path: &str) {
    const MOST: u64 = 1 << 20;
    let read = std::fs::metadata(path).and_then(|m| {
        if m.len() > MOST {
            Err(std::io::Error::other("the file is over 1 MB"))
        } else {
            std::fs::read(path)
        }
    });
    let ca = match read {
        Ok(bytes) => custom_ca_from(&bytes),
        Err(e) => {
            toast(Level::Error, format!("Could not read {path}: {e}"));
            return;
        }
    };
    let Some(ca) = ca else {
        toast(
            Level::Error,
            format!("{path} holds no CA certificate WebProbe can use"),
        );
        return;
    };
    let mut options = webprobe_core::net::network_options(&app.shared);
    if options
        .custom_ca_certificates
        .iter()
        .any(|c| c.pem == ca.pem)
    {
        toast(Level::Warn, format!("{} is already in the list", ca.name));
        return;
    }
    options.custom_ca_certificates.push(ca);
    for note in webprobe_core::net::set_network_options(&app.shared, options) {
        toast(Level::Error, note);
    }
}

fn custom_ca_list(app: &mut App, ui: &mut Ui) {
    section(ui, "Custom CA certificates");
    hint(
        ui,
        "With upstream verification on, a server certificate that chains to one of these is accepted as well as one from a public CA.",
    );
    let mut options = webprobe_core::net::network_options(&app.shared);
    let mut remove = None;
    for (i, ca) in options.custom_ca_certificates.iter().enumerate() {
        ui.horizontal(|ui| {
            ui.label(RichText::new(&ca.name).size(12.5).color(theme::ink()));
            if ui.small_button("Remove").clicked() {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = remove {
        options.custom_ca_certificates.remove(i);
        for note in webprobe_core::net::set_network_options(&app.shared, options) {
            toast(Level::Error, note);
        }
    }
    let path_id = egui::Id::unique("custom_ca_path");
    let mut path: String = ui.data_mut(|d| d.get_temp(path_id)).unwrap_or_default();
    ui.horizontal(|ui| {
        crate::file_chooser::path_field(
            ui,
            "custom_ca_file",
            &mut path,
            "certificate .pem, .crt or .der",
            330.0,
            crate::file_chooser::Mode::Open,
        );
        if ui
            .add_enabled(!path.trim().is_empty(), egui::Button::new("Add"))
            .clicked()
        {
            add_custom_ca(app, path.trim());
            path.clear();
        }
    });
    ui.data_mut(|d| d.insert_temp(path_id, path));
}

/// The certificates servers presented, read again only when one is added.
fn server_certificate_list(ui: &mut Ui) {
    section(ui, "Server TLS certificates");
    type Rows = Arc<Vec<tls::ServerCertificate>>;
    let id = egui::Id::unique("server_certificates");
    let revision = tls::server_certificates_revision();
    let cached: Option<(u64, Rows)> = ui.data_mut(|d| d.get_temp(id));
    let rows = match cached {
        Some((at, rows)) if at == revision => rows,
        _ => {
            let rows: Rows = Arc::new(tls::server_certificates());
            ui.data_mut(|d| d.insert_temp(id, (revision, rows.clone())));
            rows
        }
    };
    if rows.is_empty() {
        hint(
            ui,
            "None yet: certificates appear as WebProbe connects to servers.",
        );
        return;
    }
    hint(
        ui,
        "Host, subject, issuer, and the intermediate CA certificates the server sent with it.",
    );
    let row_height = ui.text_style_height(&egui::TextStyle::Body);
    egui::ScrollArea::vertical()
        .id_salt("server_certificates_rows")
        .max_height(160.0)
        .show_rows(ui, row_height, rows.len(), |ui, shown| {
            egui::Grid::new("server_certificates_grid")
                .num_columns(4)
                .striped(ui_prefs::striped())
                .show(ui, |ui| {
                    for c in &rows[shown] {
                        for text in [&c.host, &c.name, &c.issuer, &c.intermediates] {
                            ui.label(RichText::new(text).size(12.5));
                        }
                        ui.end_row();
                    }
                });
        });
}

pub fn tls_page(app: &mut App, ui: &mut Ui) {
    title(ui, "TLS");
    crate::tools::tls_negotiation(app, ui);
    custom_ca_list(app, ui);
    ui.add_space(10.0);
    crate::tools::client_certificates(app, ui);
    ui.add_space(10.0);
    server_certificate_list(ui);
}

pub fn http_page(app: &mut App, ui: &mut Ui) {
    title(ui, "HTTP");
    crate::proxy_settings::redirections_setting(app, ui);
    ui.add_space(10.0);
    crate::proxy_settings::streaming_responses(app, ui);
    ui.add_space(10.0);
    interim_responses(app, ui);
    ui.add_space(10.0);
    crate::proxy_settings::http2_setting(app, ui);
}

pub(crate) fn interim_responses(app: &mut App, ui: &mut Ui) {
    let mut tools = webprobe_core::tool_settings::get(&app.shared);
    if ui
        .checkbox(
            &mut tools.keep_interim_responses,
            "Keep interim responses (100 Continue, 103 Early Hints)",
        )
        .on_hover_text(
            "Shown above the response they came before, and passed on to the Proxy's client. \
             The response itself is always the final one. Burp's \"Remove 100 Continue headers\" is the opposite of this.",
        )
        .changed()
    {
        webprobe_core::tool_settings::set(&app.shared, tools);
    }
}

// ---- User interface ----

/// A list of header names, one per line. The text as typed is kept while it
/// still means the same list, so a new line is not eaten while typing.
fn header_list(ui: &mut Ui, id: &str, names: &mut Vec<String>) {
    let id = egui::Id::unique(id);
    let read = |text: &str| Some(crate::tools::legacy_host_lines(text));
    crate::widgets::typed(
        ui,
        id,
        names,
        |n| n.join("\n"),
        read,
        |ui, text| {
            ui.add(
                egui::TextEdit::multiline(text)
                    .desired_rows(4)
                    .desired_width(320.0)
                    .hint_text("one header name per line, for example Sec-Fetch-Mode")
                    .font(egui::TextStyle::Monospace),
            )
        },
    );
}

pub fn message_editor_page(ui: &mut Ui) {
    title(ui, "Message editor");
    let (before, scale_before) = ui_prefs::with(|p| (p.editor.clone(), p.editor_font_scale));
    let mut e = before.clone();
    let mut scale = scale_before;
    section(ui, "HTTP message display");
    ui.horizontal(|ui| {
        ui.label("Font size:");
        ui.add(
            egui::DragValue::new(&mut scale)
                .range(0.7..=2.0)
                .speed(0.01)
                .custom_formatter(|v, _| format!("{:.0}%", v * 100.0))
                .custom_parser(|s| {
                    s.trim_end_matches('%')
                        .trim()
                        .parse::<f64>()
                        .ok()
                        .map(|v| v / 100.0)
                }),
        );
    });
    ui.checkbox(&mut e.highlight_requests, "Highlight request syntax");
    ui.checkbox(&mut e.highlight_responses, "Highlight response syntax");
    let mut pretty = e.default_view == EditorView::Pretty;
    if ui
        .checkbox(&mut pretty, "Pretty print by default")
        .changed()
    {
        e.default_view = if pretty {
            EditorView::Pretty
        } else {
            EditorView::Raw
        };
    }
    let mut hide = !e.decode_on_hover;
    ui.checkbox(&mut hide, "Hide decoded text on hover");
    e.decode_on_hover = !hide;
    section(ui, "Character sets");
    let named = ![CHARSET_AUTO, CHARSET_DEFAULT, CHARSET_RAW].contains(&e.charset.as_str());
    for (value, label) in [
        (CHARSET_DEFAULT, "Use the platform default (UTF-8)"),
        (
            CHARSET_AUTO,
            "Recognize automatically based on message headers",
        ),
        (CHARSET_RAW, "Display as raw bytes"),
    ] {
        if ui.radio(e.charset == value, label).clicked() {
            e.charset = value.to_string();
        }
    }
    ui.horizontal(|ui| {
        let names = webprobe_core::charset::NAMED_CHARSETS;
        if ui.radio(named, "Use a specific character set:").clicked() && !named {
            e.charset = names[0].to_string();
        }
        ui.add_enabled_ui(named, |ui| {
            egui::ComboBox::from_id_salt("message_charset")
                .selected_text(if named { e.charset.as_str() } else { names[0] })
                .show_ui(ui, |ui| {
                    for name in names {
                        ui.selectable_value(&mut e.charset, name.to_string(), *name);
                    }
                });
        });
    });
    section(ui, "HTTP message search");
    ui.checkbox(&mut e.case_sensitive_search, "Case sensitive");
    ui.checkbox(&mut e.regex_search, "Regex");
    ui.checkbox(
        &mut e.scroll_to_match,
        "Auto-scroll to match when text changes",
    );
    section(ui, "Hide request headers");
    ui.checkbox(
        &mut e.hide_request_headers,
        "Hide the following headers by default:",
    );
    header_list(ui, "hidden_request_headers", &mut e.hidden_request_headers);
    section(ui, "Hide response headers");
    ui.checkbox(
        &mut e.hide_response_headers,
        "Hide the following headers by default: ",
    );
    header_list(
        ui,
        "hidden_response_headers",
        &mut e.hidden_response_headers,
    );
    hint(
        ui,
        "Hidden headers are left out of the Pretty view only. Raw, Hex and the stored message keep them. View, wrap and search choices apply to panes opened from now on.",
    );
    if e != before || scale != scale_before {
        ui_prefs::update(|p| {
            p.editor = e;
            p.editor_font_scale = scale;
        });
    }
}

const WIDGETS: [Section; 6] = [
    Section::Attributes,
    Section::Query,
    Section::Body,
    Section::Cookies,
    Section::Headers,
    Section::ResponseHeaders,
];

/// Put `name` in or take it out of `list`.
fn set_member(list: &mut Vec<String>, name: &str, member: bool) {
    list.retain(|n| n != name);
    if member {
        list.push(name.to_string());
    }
}

pub fn side_panel_page(app: &mut App, ui: &mut Ui) {
    title(ui, "Side panel");
    let before = ui_prefs::with(|p| p.side_panel.clone());
    let mut side = before.clone();
    section(ui, "Default side panel layout");
    ui.radio_value(
        &mut side.always_collapsed,
        false,
        "Auto-expanded when there is enough space",
    );
    ui.radio_value(&mut side.always_collapsed, true, "Always collapsed");
    section(ui, "Inspector widgets");
    egui::Grid::new("inspector_widgets")
        .num_columns(4)
        .spacing([16.0, 4.0])
        .show(ui, |ui| {
            for heading in ["Widget", "Show", "Open by default", "Wrap text"] {
                ui.label(RichText::new(heading).size(12.0).color(theme::ink_faint()));
            }
            ui.end_row();
            for widget in WIDGETS {
                let name = widget.label();
                ui.label(name);
                let mut shown = !side.hidden_widgets.iter().any(|w| w == name);
                if ui.checkbox(&mut shown, "").changed() {
                    set_member(&mut side.hidden_widgets, name, !shown);
                }
                let mut open = side.open_widgets.iter().any(|w| w == name);
                if ui.checkbox(&mut open, "").changed() {
                    set_member(&mut side.open_widgets, name, open);
                }
                let mut wrap = side.wrapped_widgets.iter().any(|w| w == name);
                if ui.checkbox(&mut wrap, "").changed() {
                    set_member(&mut side.wrapped_widgets, name, wrap);
                }
                ui.end_row();
            }
        });
    if side != before {
        if side.always_collapsed != before.always_collapsed {
            app.detail.dock_sel = if side.always_collapsed { 2 } else { 0 };
            app.target.site_insp_open = !side.always_collapsed;
        }
        if side.open_widgets != before.open_widgets {
            let open: std::collections::BTreeSet<String> =
                side.open_widgets.iter().cloned().collect();
            app.detail.insp.open = open.clone();
            app.target.site_insp.open = open;
        }
        ui_prefs::update(|p| p.side_panel = side);
    }
}

// ---- Suite ----

/// The suite settings as a page edits them; written back when changed.
fn edit_suite(
    app: &mut App,
    ui: &mut Ui,
    page: impl FnOnce(&mut App, &mut Ui, &mut ui_prefs::Suite),
) {
    let before = ui_prefs::with(|p| p.suite.clone());
    let mut suite = before.clone();
    page(app, ui, &mut suite);
    if suite != before {
        if suite.pause_tasks_on_start != before.pause_tasks_on_start {
            webprobe_core::tasks::set_pause_on_open(&app.shared, suite.pause_tasks_on_start);
        }
        ui_prefs::update(|p| p.suite = suite);
    }
}

pub fn startup_page(app: &mut App, ui: &mut Ui) {
    title(ui, "Startup behavior");
    edit_suite(app, ui, |_, ui, s| {
        section(ui, "Automated tasks on startup");
        ui.checkbox(
            &mut s.pause_tasks_on_start,
            "Pause automated tasks by default",
        );
        hint(
            ui,
            "Applies when WebProbe starts and when it opens a project.",
        );
        section(ui, "Unrecognized project files");
        ui.checkbox(&mut s.trust_projects, "Always trust project files");
        hint(
            ui,
            "Off: WebProbe asks before it opens a project that this computer has not saved and that would switch on an upstream proxy, listeners, rules or scans.",
        );
    });
}

pub fn shutdown_page(app: &mut App, ui: &mut Ui) {
    title(ui, "Shutdown behavior");
    edit_suite(app, ui, |_, ui, s| {
        section(ui, "WebProbe's closing behavior");
        let mut silent = !s.confirm_close;
        if ui
            .checkbox(&mut silent, "Don't confirm before closing WebProbe")
            .changed()
        {
            s.confirm_close = !silent;
        }
    });
}

pub fn temp_files_page(app: &mut App, ui: &mut Ui) {
    title(ui, "Temporary files location");
    edit_suite(app, ui, |_, ui, s| {
        let id = egui::Id::unique("temp_dir_custom");
        let text_id = egui::Id::unique("temp_dir_text");
        let mut custom: bool = ui
            .data_mut(|d| d.get_temp(id))
            .unwrap_or(!s.temp_dir.is_empty());
        let mut text: String = ui
            .data_mut(|d| d.get_temp(text_id))
            .unwrap_or_else(|| s.temp_dir.clone());
        ui.radio_value(&mut custom, false, "Use default directory");
        ui.radio_value(&mut custom, true, "Use custom location:");
        ui.add_enabled_ui(custom, |ui| {
            crate::file_chooser::path_field(
                ui,
                "temp_files_dir",
                &mut text,
                "folder",
                420.0,
                crate::file_chooser::Mode::Open,
            );
        });
        // Choosing a file in the browser means its folder.
        let mut chosen = std::path::PathBuf::from(text.trim());
        if chosen.is_file() {
            chosen.pop();
        }
        let chosen = chosen.to_string_lossy().into_owned();
        let usable = std::path::Path::new(&chosen).is_absolute();
        s.temp_dir = if custom && usable {
            chosen
        } else {
            String::new()
        };
        if custom && !usable {
            hint(
                ui,
                "Enter the full path of a folder; until then the default is used.",
            );
        }
        hint(
            ui,
            "Recorded message bodies are kept in files here while WebProbe runs. A change applies from the next start. The WEBPROBE_BODY_DIR environment variable, when set, wins over this.",
        );
        ui.data_mut(|d| {
            d.insert_temp(id, custom);
            d.insert_temp(text_id, text);
        });
    });
}

pub fn performance_page(app: &mut App, ui: &mut Ui) {
    title(ui, "Performance");
    edit_suite(app, ui, |app, ui, s| {
        let id = egui::Id::unique("perf_dir_on");
        let text_id = egui::Id::unique("perf_dir_text");
        let mut on: bool = ui
            .data_mut(|d| d.get_temp(id))
            .unwrap_or(!s.perf_dir.is_empty());
        let mut text: String = ui
            .data_mut(|d| d.get_temp(text_id))
            .unwrap_or_else(|| s.perf_dir.clone());
        ui.checkbox(&mut on, "Log performance data to a local directory:");
        ui.add_enabled_ui(on, |ui| {
            crate::file_chooser::path_field(
                ui,
                "performance_log_dir",
                &mut text,
                "folder",
                420.0,
                crate::file_chooser::Mode::Open,
            );
        });
        // Only a folder that exists: a path still being typed starts nothing.
        let mut chosen = std::path::PathBuf::from(text.trim());
        if chosen.is_file() {
            chosen.pop();
        }
        let usable = chosen.is_absolute() && chosen.is_dir();
        s.perf_dir = if on && usable {
            chosen.to_string_lossy().into_owned()
        } else {
            String::new()
        };
        if on && !usable {
            hint(
                ui,
                "Enter the full path of a folder that exists; until then nothing is written.",
            );
        } else if on {
            match app.diag.perf_log.status() {
                Some(Ok(file)) => hint(ui, &format!("Writing to {}", file.display())),
                Some(Err(why)) => hint(ui, &format!("Nothing is written: {why}")),
                None => {}
            }
        }
        hint(
            ui,
            "One row of a CSV file every ten seconds: memory, processor time, how long the window took to draw, and the number of messages. It holds no hosts or message contents, and WebProbe sends it to nobody. Each start writes a file of its own.",
        );
        ui.data_mut(|d| {
            d.insert_temp(id, on);
            d.insert_temp(text_id, text);
        });
    });
}

pub fn backup_page(app: &mut App, ui: &mut Ui) {
    title(ui, "Automatic backup");
    edit_suite(app, ui, |app, ui, s| {
        ui.horizontal(|ui| {
            ui.checkbox(
                &mut s.backup_enabled,
                "Automatically back up the project every",
            );
            ui.add_enabled(
                s.backup_enabled,
                egui::DragValue::new(&mut s.backup_minutes).range(1..=24 * 60),
            );
            ui.label("minutes");
        });
        ui.add_enabled_ui(s.backup_enabled, |ui| {
            ui.checkbox(&mut s.backup_in_scope_only, "Include in-scope items only");
            ui.checkbox(
                &mut s.backup_delete_on_exit,
                "Delete backup file on clean shutdown of WebProbe",
            );
        });
        hint(
            ui,
            "The backup is written beside the project file, with .backup added to its name. Temporary projects are not backed up.",
        );
        hint(
            ui,
            &format!(
                "This project's backup: {}",
                crate::backup::backup_path(std::path::Path::new(&app.proj.path)).display()
            ),
        );
    });
}

// ---- REST API ----

/// A new API key: 32 letters and digits from the system's random source.
fn new_api_key() -> String {
    use rand::Rng as _;
    rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(32)
        .map(char::from)
        .collect()
}

/// Start the REST API with the settings in force.
pub(crate) fn start_rest_api(app: &mut App) {
    let state = api_state(&app.shared);
    let api = state.config.lock().clone();
    if state
        .started
        .swap(true, std::sync::atomic::Ordering::SeqCst)
    {
        return;
    }
    let definitions = webprobe_report::report::KnowledgeBase::discover().rest_api_definitions();
    #[cfg(feature = "agent")]
    webprobe_core::agent_access::before_start(&app.shared, &api);
    match webprobe_core::rest_api::start(&app.shared, &api, definitions) {
        Ok(address) => {
            state.config.lock().enabled = true;
            toast(Level::Success, format!("REST API listening on {address}"));
        }
        Err(e) => {
            state
                .started
                .store(false, std::sync::atomic::Ordering::SeqCst);
            toast(Level::Error, format!("REST API did not start: {e}"));
        }
    }
}

fn stop_rest_api(app: &mut App) {
    if webprobe_core::rest_api::stop(&app.shared) {
        api_state(&app.shared).config.lock().enabled = false;
        toast(Level::Success, "REST API stopped");
    }
}

fn service_url(api: &ApiConfig) -> String {
    let host = api.address.clone().unwrap_or_else(|| {
        if api.listen_mode == "all_interfaces" {
            "0.0.0.0".to_string()
        } else {
            "127.0.0.1".to_string()
        }
    });
    format!("http://{host}:{}/", api.port)
}

pub fn rest_api_page(app: &mut App, ui: &mut Ui) {
    title(ui, "REST API");
    let state = api_state(&app.shared);
    let before = state.config.lock().clone();
    let mut api = before.clone();
    let running = state.started.load(std::sync::atomic::Ordering::SeqCst);
    ui.label(format!("Service URL: {}", service_url(&api)));
    ui.add_enabled_ui(!running, |ui| {
        ui.horizontal(|ui| {
            ui.label("Port");
            ui.add(egui::DragValue::new(&mut api.port).range(1..=u16::MAX));
            ui.radio_value(
                &mut api.listen_mode,
                "loopback_only".to_string(),
                "Loopback only",
            );
            ui.radio_value(
                &mut api.listen_mode,
                "all_interfaces".to_string(),
                "All interfaces",
            );
        });
        ui.horizontal(|ui| {
            ui.label("Specific address");
            let mut address = api.address.clone().unwrap_or_default();
            ui.add(
                egui::TextEdit::singleline(&mut address)
                    .desired_width(180.0)
                    .hint_text("none"),
            );
            api.address = (!address.trim().is_empty()).then_some(address);
        });
        ui.checkbox(
            &mut api.insecure_mode,
            "Allow access without API key (using this option is not secure)",
        );
    });
    section(ui, "API Keys");
    ui.add_enabled_ui(!running, |ui| {
        let mut remove = None;
        for (i, key) in api.keys.iter().enumerate() {
            ui.horizontal(|ui| {
                // Enough to tell keys apart without showing one.
                let start: String = key.chars().take(4).collect();
                ui.label(
                    RichText::new(format!("{start}..."))
                        .monospace()
                        .color(theme::ink()),
                );
                if ui.small_button("Copy").clicked() {
                    ui.ctx().copy_text(key.clone());
                }
                if ui.small_button("Delete").clicked() {
                    remove = Some(i);
                }
            });
        }
        if let Some(i) = remove {
            api.keys.remove(i);
        }
        if ui.button("New").clicked() {
            api.keys.push(new_api_key());
        }
    });
    if api != before {
        *state.config.lock() = api.clone();
    }
    // Not only while the service is stopped: a pause is for one that runs.
    #[cfg(feature = "agent")]
    crate::agent_access_ui::show(&app.shared, ui, &api);
    ui.add_space(8.0);
    let mut run = running;
    if ui.checkbox(&mut run, "Service running").changed() {
        if run {
            start_rest_api(app);
        } else {
            stop_rest_api(app);
        }
    }
    hint(
        ui,
        "Stop the service to change its address or keys. These settings are kept with Save user options.",
    );
}

// ---- Closing ----

/// Whether a request to close the window is answered with a question.
fn asks_before_closing(confirm: bool, agreed: bool, restarting: bool, unattended: bool) -> bool {
    confirm && !agreed && !restarting && !unattended
}

/// Settings > Suite > Shutdown behavior: hold a request to close the window
/// until the user agrees. Called every frame. A restart has asked already;
/// a signal, a screenshot run and a scripted run have nobody to ask.
pub(crate) fn confirm_close(app: &App, ctx: &egui::Context) {
    let id = egui::Id::unique("confirm_close_window");
    let agreed_id = egui::Id::unique("close_agreed");
    let unsent = app.proj.team.as_ref().map_or(0, |t| t.unsent());
    if ctx.input(|i| i.viewport().close_requested()) {
        let agreed = ctx.data(|d| d.get_temp(agreed_id)).unwrap_or(false);
        let unattended = crate::TERMINATE.load(std::sync::atomic::Ordering::SeqCst)
            || app.diag.screenshot.is_some()
            || std::env::var_os("WEBPROBE_TAB").is_some()
            || std::env::var_os("WEBPROBE_NO_START_SCREEN").is_some();
        // Changes the team server has not got are only here.
        let confirm = ui_prefs::with(|p| p.suite.confirm_close) || unsent > 0;
        if asks_before_closing(confirm, agreed, app.shell.restart.is_some(), unattended) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            crate::confirm::open(ctx, id);
        }
    }
    if crate::confirm::show(ctx, id, || crate::confirm::Confirm {
        title: "Exit".to_string(),
        question: "Close WebProbe?".to_string(),
        detail: match unsent {
            0 => "The project is saved as usual.".to_string(),
            n => webprobe_core::util::plurals(format!(
                "{n} change(s) have not reached the team server and are lost."
            )),
        },
        action: "Close".to_string(),
    }) {
        ctx.data_mut(|d| d.insert_temp(agreed_id, true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_asks_only_a_user_who_wants_to_be_asked() {
        assert!(asks_before_closing(true, false, false, false));
        assert!(!asks_before_closing(false, false, false, false));
        assert!(!asks_before_closing(true, true, false, false));
        assert!(!asks_before_closing(true, false, true, false));
        assert!(!asks_before_closing(true, false, false, true));
    }

    #[test]
    fn a_ca_file_gives_its_certificate_and_never_its_key() {
        let authority = webprobe_core::tls::MitmAuthority::in_memory().unwrap();
        let label = "PRIVATE KEY";
        let file = format!(
            "-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n{}",
            authority.ca_pem()
        );
        let ca = custom_ca_from(file.as_bytes()).expect("certificate");
        assert!(!ca.pem.contains(label), "{}", ca.pem);
        assert!(ca.pem.contains("BEGIN CERTIFICATE"));
        assert!(custom_ca_from(b"not a certificate").is_none());
    }

    #[test]
    fn new_api_keys_are_usable_and_differ() {
        let (a, b) = (new_api_key(), new_api_key());
        assert!(webprobe_core::burp_config::valid_api_key(&a) && a.len() == 32);
        assert_ne!(a, b);
    }
}
