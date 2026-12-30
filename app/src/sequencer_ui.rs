//! The Sequencer tab: live capture, token extraction and the analysis views.

use eframe::egui::{self, RichText, Ui};

use crate::App;
use crate::net;
use crate::theme::{self};
use crate::tools::hint;
use webprobe_core::byte_text;
use webprobe_core::intruder_run::{ExtractEnd, ExtractItem, ExtractStart};

// ================= Sequencer =================

/// The `<input>` fields of an HTML response with their values, whatever the
/// order and the quotes of their attributes. The values are decoded: what a
/// browser would send.
fn input_fields(resp: &[u8]) -> Vec<(String, String)> {
    use regex::Regex;
    use std::sync::LazyLock;
    static INPUT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?is)<input\b((?:[^>"']|"[^"]*"|'[^']*')*)>"#).expect("a valid pattern")
    });
    static ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?s)([^\s"'<>/=]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#)
            .expect("a valid pattern")
    });
    let parts = crate::util::parse_http(resp);
    let body = String::from_utf8_lossy(&resp[parts.head_len.min(resp.len())..]);
    let fields = INPUT.captures_iter(&body).filter_map(|input| {
        let (mut name, mut value) = (None, String::new());
        for attribute in ATTRIBUTE.captures_iter(&input[1]) {
            let text = (2..=4)
                .find_map(|i| attribute.get(i))
                .map_or("", |m| m.as_str());
            if attribute[1].eq_ignore_ascii_case("name") {
                name = Some(crate::util::html_decode(text));
            } else if attribute[1].eq_ignore_ascii_case("value") {
                value = crate::util::html_decode(text);
            }
        }
        Some((name.filter(|n| !n.is_empty())?, value))
    });
    fields.collect()
}

/// Where the token is in a response.
#[derive(Clone, Debug, PartialEq)]
pub enum TokenAt {
    Cookie(String),
    Field(String),
    Custom(ExtractItem),
}

impl TokenAt {
    /// The place chosen in the view; `None` when it is not filled in.
    fn chosen(app: &App) -> Option<Self> {
        let state = &app.sequencer;
        let named = |name: &String| Some(name.clone()).filter(|n| !n.trim().is_empty());
        match state.loc {
            0 => named(&state.selector).map(Self::Cookie),
            1 => named(&state.field).map(Self::Field),
            _ => Self::custom(state.custom.item()).map(Self::Custom),
        }
    }

    fn custom(mut item: ExtractItem) -> Option<ExtractItem> {
        if let Some(pattern) = &mut item.regex {
            // Without a group the token is the whole match.
            let groups = regex::Regex::new(pattern).ok()?.captures_len();
            if pattern.trim().is_empty() {
                return None;
            }
            if groups == 1 {
                *pattern = format!("({pattern})");
            }
            return Some(item);
        }
        let whole = matches!(&item.start, ExtractStart::After(s) if s.is_empty())
            && matches!(&item.end, ExtractEnd::Delimiter(s) if s.is_empty());
        (!whole).then_some(item)
    }

    fn token(&self, response: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Field(field) => input_fields(response)
                .into_iter()
                .find(|(name, _)| name == field)
                .map(|(_, value)| value.into_bytes()),
            // A server that renews a session may clear the cookie first: what
            // a browser keeps is the last one.
            Self::Cookie(cookie) => crate::util::parse_http(response)
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie"))
                .filter_map(|(_, set)| set.split(';').next()?.split_once('='))
                .filter(|(name, value)| name.trim() == cookie && !value.trim().is_empty())
                .next_back()
                .map(|(_, value)| value.trim().as_bytes().to_vec()),
            Self::Custom(item) => {
                let found = webprobe_core::intruder_run::extract_value(item, response, usize::MAX)?;
                Some(byte_text::to_bytes(&found).into_owned())
            }
        }
    }
}

/// A token file for the editor. Bytes that are not UTF-8 stay, and are
/// analysed, as they are in the file.
fn read_tokens(path: &str) -> std::io::Result<String> {
    let cap = crate::util::MAX_TEXT_FILE_BYTES;
    let bytes = crate::util::read_capped(&mut std::fs::File::open(path)?, cap, path)?;
    Ok(byte_text::from_wire(&bytes))
}

fn add_sequencer_sample(app: &mut App, sample: Vec<u8>) {
    if app.sequencer.samples.is_empty() {
        app.sequencer.ignored = 0;
    }
    if app.sequencer.ignore_abnormal
        && let Some(usual) = usual_length(&app.sequencer.samples)
    {
        let allowed = webprobe_core::tool_settings::get(&app.shared).max_length_deviation;
        if sample.len().abs_diff(usual) > allowed {
            app.sequencer.ignored += 1;
            app.sequencer.status = webprobe_core::util::plurals(format!(
                "Ignored {} token(s): more than {allowed} characters longer or shorter than the usual {usual}",
                app.sequencer.ignored
            ));
            return;
        }
    }
    app.sequencer.samples.push(sample);
}

/// The length tokens have: the middle one of the last ten accepted, so that
/// an odd token among them does not count (#2369). `None` for the first ten,
/// which are accepted as they come.
fn usual_length(samples: &[Vec<u8>]) -> Option<usize> {
    let mut lengths = samples.last_chunk::<10>()?.each_ref().map(Vec::len);
    lengths.sort_unstable();
    Some(lengths[lengths.len() / 2])
}

/// Cookie names set by a response (Sequencer's "Cookie:" token locations).
/// The token location to show for a selected request (#1203): keep the
/// current choice unless it is a cookie or form field the response does not
/// have, then fall back to the first kind it does have, else Custom.
fn default_location(loc: usize, cookies: &[String], fields: &[String]) -> usize {
    match loc {
        0 if cookies.is_empty() => {
            if fields.is_empty() {
                2
            } else {
                1
            }
        }
        1 if fields.is_empty() => {
            if cookies.is_empty() {
                2
            } else {
                0
            }
        }
        l => l.min(2),
    }
}

fn set_cookie_names(resp: &[u8]) -> Vec<String> {
    let parts = crate::util::parse_http(resp);
    let mut v: Vec<String> = parts
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, val)| val.split('=').next().map(|n| n.trim().to_string()))
        .filter(|n| !n.is_empty())
        .collect();
    v.dedup();
    v
}

/// The response the names were read from. Another handle to the same bytes is
/// the same one, which is known without reading them.
#[derive(Clone)]
pub struct OneBody(webprobe_core::body::Body);

impl PartialEq for OneBody {
    fn eq(&self, other: &Self) -> bool {
        self.0.same_place(&other.0)
    }
}

/// The cookies a response sets, and the fields of its forms.
pub type Names = crate::row_cache::RowCache<OneBody, (Vec<String>, Vec<String>)>;

/// The token that the chosen place has in the selected response.
pub type Preview = crate::row_cache::RowCache<(OneBody, Option<TokenAt>), Option<String>>;

/// Hidden/form input names in an HTML response (Sequencer's "Form field:").
fn form_field_names(resp: &[u8]) -> Vec<String> {
    let mut v: Vec<String> = input_fields(resp).into_iter().map(|(n, _)| n).collect();
    v.dedup();
    v
}

pub fn sequencer(app: &mut App, ui: &mut Ui) {
    // Burp's Sequencer (live 52685): Live capture | Manual load | Sequencer
    // settings. Live capture lists requests sent here, then the token
    // location (Cookie / Form field / Custom location) and Start live capture.
    // Drain samples gathered by a running live capture.
    if let Some(buf) = &app.sequencer.live_buf {
        let got: Vec<Vec<u8>> = std::mem::take(&mut *buf.lock());
        let before = app.sequencer.samples.len();
        for t in got {
            add_sequencer_sample(app, t);
        }
        // Burp's "Auto analyze": refresh the results each time the count
        // reaches a size of Burp's sample grid (100, 200, ..., 20,000).
        let after = app.sequencer.samples.len();
        if app.sequencer.auto_analyze && crate::seq_bits::auto_analyze_due(before, after) {
            crate::sequencer_run::start_or_queue(app);
        }
    }
    crate::sequencer_run::poll(app);
    // Drain the capture thread's outcome (auto-stop reason / final
    // count) so the status line never keeps claiming "running" after
    // the thread has exited (#577).
    if let Some(outcome) = &app.sequencer.live_outcome
        && let Some(msg) = outcome.lock().take()
    {
        app.sequencer.status = match app.sequencer.ignored {
            0 => msg,
            n => webprobe_core::util::plurals(format!(
                "{msg}; {n} token(s) ignored for their length"
            )),
        };
    }
    let live_running = app
        .sequencer
        .live_stop
        .as_ref()
        .map(|f| !f.load(std::sync::atomic::Ordering::SeqCst))
        .unwrap_or(false);
    if let Some(v) = crate::msgpane::sub_tabs(
        ui,
        &["Live capture", "Manual load", "\u{E270} Sequencer settings"],
        app.sequencer.sub,
    ) {
        app.sequencer.sub = v;
    }
    ui.add_space(8.0);
    let section = |ui: &mut Ui, title: &str, sub: &str| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(crate::theme::icon::QUESTION)
                    .size(16.0)
                    .color(theme::ink_dim()),
            );
            ui.label(RichText::new(title).strong().size(14.0).color(theme::ink()));
        });
        ui.horizontal(|ui| {
            ui.add_space(28.0);
            ui.label(RichText::new(sub).size(12.5).color(theme::ink_dim()));
        });
        ui.add_space(6.0);
    };
    match app.sequencer.sub {
        0 => {
            section(
                ui,
                "Select live capture request",
                "Send requests here from other tools to configure a live capture. Select the request to use, configure the other options below, then click \"Start live capture\".",
            );
            ui.horizontal_top(|ui| {
                ui.add_space(28.0);
                ui.vertical(|ui| {
                    ui.set_width(96.0);
                    if ui
                        .add_sized(
                            [92.0, 22.0],
                            egui::Button::new(RichText::new("Remove").strong()),
                        )
                        .clicked()
                        && let Some(i) = app.sequencer.req_sel.take()
                        && i < app.sequencer.requests.len()
                    {
                        app.sequencer.requests.remove(i);
                    }
                    if ui
                        .add_sized(
                            [92.0, 22.0],
                            egui::Button::new(RichText::new("Clear").strong()),
                        )
                        .clicked()
                    {
                        app.sequencer.requests.clear();
                        app.sequencer.req_sel = None;
                    }
                });
                let cols = [
                    crate::table::Column::new("#", 70.0),
                    crate::table::Column::new("Host", 150.0),
                    crate::table::Column::new("Request", 260.0),
                ];
                let mut rows: Vec<(usize, &net::HistEntry)> =
                    app.sequencer.requests.iter().enumerate().collect();
                let mut st = app.sequencer.table.clone();
                // #1703: an empty list says how to fill it.
                st.empty_message = Some(
                    "No requests yet. Send one here from Proxy or Repeater (Send to Sequencer)."
                        .into(),
                );
                crate::table::sort_rows(&mut rows, &st, |(i, e), col| match col {
                    0 => format!("{i:020}"),
                    1 => e.host.clone(),
                    _ => format!("{} {}", e.method, e.path),
                });
                let mut pick = None;
                let sel = app.sequencer.req_sel;
                ui.allocate_ui(egui::vec2(500.0, 150.0), |ui| {
                    let view = st.view();
                    crate::table::table_body(
                        ui,
                        "seq_reqs",
                        &cols,
                        &rows,
                        &mut st,
                        19.0,
                        120.0,
                        &mut |(i, e), ui| {
                            let rr = egui::Rect::from_min_size(
                                ui.cursor().min,
                                egui::vec2(ui.available_width(), 19.0),
                            );
                            if sel == Some(*i) {
                                ui.painter().rect_filled(rr, 0.0, theme::selection_bg());
                            }
                            let row = ui
                                .horizontal(|ui| {
                                    crate::table::cells(
                                        ui,
                                        &cols,
                                        &view,
                                        19.0,
                                        &[
                                            (0, (i + 1).to_string(), None),
                                            (1, crate::net::history_host(e), None),
                                            (2, format!("{} {}", e.method, e.path), None),
                                        ],
                                    );
                                })
                                .response
                                .interact(egui::Sense::click());
                            if row.clicked() {
                                pick = Some(*i);
                            }
                            row.context_menu(crate::table::copy_menu);
                        },
                    );
                });
                app.sequencer.table = st;
                if pick.is_some() {
                    app.sequencer.req_sel = pick;
                }
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.add_space(28.0);
                let chosen = (app.sequencer.req_sel).filter(|&i| i < app.sequencer.requests.len());
                if live_running {
                    if ui
                        .add(egui::Button::new(
                            RichText::new(format!(
                                "Stop live capture ({} tokens)",
                                app.sequencer.samples.len()
                            ))
                            .strong(),
                        ))
                        .clicked()
                        && let Some(f) = &app.sequencer.live_stop
                    {
                        f.store(true, std::sync::atomic::Ordering::SeqCst);
                        // A paused capture is waiting: let it see the stop.
                        if let Some(gate) = &app.sequencer.live_pause {
                            gate.set(false);
                        }
                    }
                    // Burp's Pause / Resume: the capture keeps its tokens
                    // and sends nothing while paused.
                    if let Some(gate) = app.sequencer.live_pause.clone() {
                        let paused = gate.paused();
                        if ui.button(if paused { "Resume" } else { "Pause" }).clicked() {
                            gate.set(!paused);
                            app.sequencer.status = if paused {
                                "live capture running".into()
                            } else {
                                "live capture paused".into()
                            };
                        }
                    }
                } else if ui
                    .add_enabled(
                        chosen.is_some(),
                        egui::Button::new(RichText::new("Start live capture").strong()),
                    )
                    .clicked()
                    && let Some(i) = chosen
                {
                    let e = app.sequencer.requests[i].clone();
                    start_live_capture(app, e);
                }
                ui.add_space(10.0);
                ui.label(
                    RichText::new("Stop after")
                        .size(12.5)
                        .color(theme::ink_dim()),
                );
                ui.add(
                    egui::DragValue::new(&mut app.sequencer.capture_limit)
                        .range(100..=20_000)
                        .speed(50.0),
                );
                ui.label(RichText::new("tokens").size(12.5).color(theme::ink_dim()));
                ui.checkbox(&mut app.sequencer.auto_analyze, "Auto analyze");
                if !app.sequencer.samples.is_empty() {
                    ui.add_space(10.0);
                    if ui
                        .button(format!(
                            "Analyze now ({} tokens)",
                            app.sequencer.samples.len()
                        ))
                        .clicked()
                    {
                        crate::sequencer_run::start(app);
                    }
                    // Burp's "Copy tokens" and "Save tokens": one per line.
                    if ui.button("Copy tokens").clicked() {
                        let text = tokens_text(&app.sequencer.samples);
                        ui.ctx()
                            .copy_text(String::from_utf8_lossy(&text).into_owned());
                        crate::feedback::toast(
                            crate::feedback::Level::Success,
                            webprobe_core::util::plurals(format!(
                                "{} token(s) copied",
                                app.sequencer.samples.len()
                            )),
                        );
                    }
                    if ui.button("Save tokens").clicked() {
                        crate::save_as::ask(vec![(
                            "tokens.txt".to_string(),
                            tokens_text(&app.sequencer.samples),
                        )]);
                    }
                    let clear_id = egui::Id::unique("confirm_clear_sequencer_tokens");
                    if ui.button("Clear tokens").clicked() {
                        crate::confirm::open(ui.ctx(), clear_id);
                    }
                    let n = app.sequencer.samples.len();
                    if crate::confirm::show(ui.ctx(), clear_id, || {
                        crate::confirm::Confirm::remove("Clear tokens", n, "token", "tokens")
                    }) {
                        app.sequencer.samples.clear();
                        app.sequencer.stats = None;
                        app.sequencer.report = None;
                        app.sequencer.bits = None;
                    }
                }
            });
            ui.add_space(10.0);
            let r = ui.cursor();
            ui.painter().hline(
                ui.max_rect().x_range(),
                r.top(),
                egui::Stroke::new(1.0, theme::line()),
            );
            ui.add_space(10.0);
            section(
                ui,
                "Token location within response",
                "Select the location in the response where the token appears.",
            );
            let resp = app
                .sequencer
                .req_sel
                .and_then(|i| app.sequencer.requests.get(i))
                .filter(|e| crate::detail_view::at_hand(&app.shared, e))
                .and_then(|e| e.resp_raw.clone())
                .unwrap_or_default();
            let names = (app.sequencer.names).rows_for(OneBody(resp.clone()), || {
                (set_cookie_names(&resp), form_field_names(&resp))
            });
            let (cookies, fields) = (&names.0, &names.1);
            // Like Burp, pick a token the selected response actually carries
            // instead of keeping a name it does not set.
            if !cookies.is_empty() && !cookies.contains(&app.sequencer.selector) {
                app.sequencer.selector = cookies[0].clone();
            }
            if !fields.is_empty() && !fields.contains(&app.sequencer.field) {
                app.sequencer.field = fields[0].clone();
            }
            // Burp (#1203): with no request selected the three locations are
            // disabled and none is chosen; once a request is selected, a
            // location its response cannot supply is not left selected.
            let has_req = app.sequencer.req_sel.is_some();
            if has_req {
                app.sequencer.loc = default_location(app.sequencer.loc, cookies, fields);
            }
            let current = has_req.then_some(app.sequencer.loc);
            let shown = |n: usize| current == Some(n);
            ui.add_enabled_ui(has_req, |ui| {
                egui::Grid::new("seq_loc")
                    .num_columns(3)
                    .spacing([8.0, 6.0])
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.add_space(28.0);
                            if ui.radio(shown(0), "Cookie:").clicked() {
                                app.sequencer.loc = 0;
                            }
                        });
                        egui::ComboBox::from_id_salt("seq_cookie")
                            .width(340.0)
                            .selected_text(if shown(0) {
                                app.sequencer.selector.clone()
                            } else {
                                String::new()
                            })
                            .show_ui(ui, |ui| {
                                for n in cookies {
                                    if ui
                                        .selectable_label(*n == app.sequencer.selector, n)
                                        .clicked()
                                    {
                                        app.sequencer.loc = 0;
                                        app.sequencer.selector = n.clone();
                                    }
                                }
                            });
                        ui.label("");
                        ui.end_row();
                        ui.horizontal(|ui| {
                            ui.add_space(28.0);
                            if ui.radio(shown(1), "Form field:").clicked() {
                                app.sequencer.loc = 1;
                            }
                        });
                        egui::ComboBox::from_id_salt("seq_field")
                            .width(340.0)
                            .selected_text(if shown(1) {
                                app.sequencer.field.clone()
                            } else {
                                String::new()
                            })
                            .show_ui(ui, |ui| {
                                for n in fields {
                                    if ui.selectable_label(*n == app.sequencer.field, n).clicked() {
                                        app.sequencer.loc = 1;
                                        app.sequencer.field = n.clone();
                                    }
                                }
                            });
                        ui.label("");
                        ui.end_row();
                        ui.horizontal(|ui| {
                            ui.add_space(28.0);
                            if ui.radio(shown(2), "Custom location:").clicked() {
                                app.sequencer.loc = 2;
                            }
                        });
                        if app.sequencer.custom.regex_mode {
                            let text = egui::TextEdit::singleline(&mut app.sequencer.custom.regex)
                                .desired_width(340.0);
                            if ui.add(text).changed() {
                                app.sequencer.loc = 2;
                            }
                        } else {
                            ui.label(app.sequencer.custom.item().label());
                        }
                        if ui
                            .button(RichText::new("Configure").strong())
                            .on_hover_text("Say where the token starts and ends, or give a regular expression whose first group is the token")
                            .clicked()
                        {
                            app.sequencer.loc = 2;
                            app.sequencer.custom_open = !app.sequencer.custom_open;
                        }
                        ui.end_row();
                    });
                if shown(2) && app.sequencer.custom_open {
                    ui.horizontal(|ui| {
                        ui.add_space(28.0);
                        ui.vertical(|ui| app.sequencer.custom.ui(ui));
                    });
                }
                if has_req {
                    let at = TokenAt::chosen(app);
                    let found = (app.sequencer.preview)
                        .rows_for((OneBody(resp.clone()), at.clone()), || {
                            let token = at.as_ref()?.token(&resp)?;
                            let text = String::from_utf8_lossy(&token).into_owned();
                            Some(text.chars().take(120).collect())
                        });
                    let text = match (&*found, at) {
                        (_, None) => "Choose where the token is.".to_string(),
                        (Some(token), _) => format!("Token in this response: {token}"),
                        (None, _) => "This response has no token there.".to_string(),
                    };
                    ui.horizontal(|ui| {
                        ui.add_space(28.0);
                        ui.label(RichText::new(text).size(12.5).color(theme::ink_dim()));
                    });
                }
            });
            if live_running {
                // Burp's capture results show requests/tokens/errors
                // live; keep repainting while the capture runs so the
                // counts stay fresh without further input (#577).
                ui.ctx().request_repaint();
                let (reqs, errs) = app
                    .sequencer
                    .live_counts
                    .as_ref()
                    .map(|c| {
                        (
                            c.0.load(std::sync::atomic::Ordering::SeqCst),
                            c.1.load(std::sync::atomic::Ordering::SeqCst),
                        )
                    })
                    .unwrap_or_default();
                ui.add_space(6.0);
                hint(
                    ui,
                    &format!(
                        "live capture running: {reqs} requests, {} tokens, {errs} errors",
                        app.sequencer.samples.len()
                    ),
                );
            } else if !app.sequencer.status.is_empty() {
                ui.add_space(6.0);
                hint(ui, &app.sequencer.status);
            }
        }
        1 => {
            section(
                ui,
                "Manual load",
                "Paste or load a list of tokens (one per line), then click \"Analyze now\".",
            );
            ui.horizontal_top(|ui| {
                ui.add_space(28.0);
                ui.vertical(|ui| {
                    if ui
                        .add_sized(
                            [92.0, 22.0],
                            egui::Button::new(RichText::new("Load ...").strong()),
                        )
                        .clicked()
                    {
                        match read_tokens(app.sequencer.load_path.trim()) {
                            Ok(t) => app.sequencer.manual.push_str(&t),
                            Err(e) => crate::feedback::toast(
                                crate::feedback::Level::Error,
                                format!("Could not read the token file: {e}"),
                            ),
                        }
                    }
                    crate::file_chooser::path_field(
                        ui,
                        "sequencer_load",
                        &mut app.sequencer.load_path,
                        "file",
                        92.0,
                        crate::file_chooser::Mode::Open,
                    );
                    if ui
                        .add_sized(
                            [92.0, 22.0],
                            egui::Button::new(RichText::new("Clear").strong()),
                        )
                        .clicked()
                    {
                        app.sequencer.manual.clear();
                    }
                });
                // A loaded token file can run to thousands of lines: the box
                // scrolls inside a fixed height, so the Analyze button and the
                // results below it stay on screen.
                egui::ScrollArea::vertical()
                    .id_salt("seq_manual_tokens")
                    .max_height(170.0)
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut app.sequencer.manual)
                                .font(egui::TextStyle::Monospace)
                                .desired_rows(10)
                                .desired_width(500.0),
                        );
                    });
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add_space(28.0);
                let analyze = ui
                    .add_enabled(
                        !live_running && !app.sequencer.manual.trim().is_empty(),
                        egui::Button::new(RichText::new("Analyze now").strong()),
                    )
                    .on_disabled_hover_text(if live_running {
                        "Stop the live capture first: its tokens go into the same analysis"
                    } else {
                        "Load, paste or type the tokens first"
                    })
                    .clicked();
                // The captured tokens cost requests: they can be shown again.
                let kept = app.sequencer.captured.len();
                if kept > 0
                    && !live_running
                    && ui
                        .button(webprobe_core::util::plurals(format!(
                            "Back to the {kept} captured token(s)"
                        )))
                        .clicked()
                {
                    app.sequencer.samples = std::mem::take(&mut app.sequencer.captured);
                    app.sequencer.samples_live = true;
                    crate::sequencer_run::start_afresh(app);
                }
                if analyze {
                    let samples = std::mem::take(&mut app.sequencer.samples);
                    if app.sequencer.samples_live {
                        app.sequencer.captured = samples;
                    }
                    app.sequencer.samples_live = false;
                    for line in app
                        .sequencer
                        .manual
                        .clone()
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                    {
                        add_sequencer_sample(app, byte_text::to_bytes(line.trim()).into_owned());
                    }
                    crate::sequencer_run::start_afresh(app);
                }
                crate::tool_pages::manual_load_summary(ui, &app.sequencer.manual);
            });
        }
        _ => {
            section(ui, "Token handling", "Settings applied to captured tokens.");
            crate::tool_pages::sequencer_live_capture(app, ui);
            analysis_settings(ui, &mut app.sequencer.settings);
        }
    }
    crate::sequencer_run::show(app, ui);
    // The estimate of the randomness first, as Burp has it.
    // Each Analyze action computes the results from its exact samples; two
    // unrelated manual batches may have the same sample count.
    match &app.sequencer.stats {
        Some(_) => match &app.sequencer.bits {
            Some(Ok(bits)) => crate::analysis_ui::show_bit_report(
                ui,
                bits,
                &app.sequencer.samples,
                &mut app.sequencer.export_path,
            ),
            Some(Err(refusal)) => {
                ui.add_space(8.0);
                ui.label(
                    RichText::new(refusal.to_string())
                        .size(12.5)
                        .color(theme::ink_dim()),
                );
            }
            None => {}
        },
        None => app.sequencer.bits = None,
    }
    if let Some(stats) = &app.sequencer.stats {
        ui.add_space(10.0);
        ui.label(
            RichText::new("Token statistics")
                .strong()
                .size(14.0)
                .color(theme::ink()),
        );
        egui::Grid::new("seq_stats")
            .striped(crate::ui_prefs::striped())
            .num_columns(2)
            .show(ui, |ui| {
                for (k, v) in [
                    ("Samples", stats.sample_count.to_string()),
                    ("Token length", stats.token_length.to_string()),
                    (
                        "Pooled byte entropy (bits/byte)",
                        format!("{:.4}", stats.bits_per_character),
                    ),
                ] {
                    ui.label(RichText::new(k).size(12.5).color(theme::ink()));
                    ui.label(RichText::new(v).size(12.5).color(theme::ink_dim()));
                    ui.end_row();
                }
            });
    }
    if app.sequencer.stats.is_some() {
        hint(
            ui,
            "Pooled character statistics describe the alphabet, not token unpredictability. See the overall result above.",
        );
    }
    if let Some(report) = &app.sequencer.report {
        ui.add_space(8.0);
        crate::analysis_ui::show_sequencer_report(ui, report);
    }
}

/// Burp's analysis options: token handling (padding, base64) and the tests
/// to run.
fn analysis_settings(ui: &mut Ui, s: &mut crate::seq_bits::Settings) {
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.add_space(28.0);
        ui.label("Pad short tokens at:");
        ui.radio_value(&mut s.pad_at_end, false, "Start");
        ui.radio_value(&mut s.pad_at_end, true, "End");
        ui.add_space(12.0);
        ui.label("Pad with:");
        let mut pad = char::from(s.pad_byte).to_string();
        if ui
            .add(egui::TextEdit::singleline(&mut pad).desired_width(24.0))
            .changed()
            && let Some(b) = pad.bytes().last()
        {
            s.pad_byte = b;
        }
    });
    ui.horizontal(|ui| {
        ui.add_space(28.0);
        ui.checkbox(&mut s.base64_decode, "Base64-decode before analyzing");
    });
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.add_space(28.0);
        ui.label(RichText::new("Token analysis").strong().color(theme::ink()));
    });
    ui.horizontal(|ui| {
        ui.add_space(28.0);
        ui.label("Character-level analysis:");
        ui.checkbox(&mut s.count, "Count");
        ui.checkbox(&mut s.transitions, "Transitions");
    });
    ui.horizontal_wrapped(|ui| {
        ui.add_space(28.0);
        ui.label("Bit-level analysis:");
        ui.checkbox(&mut s.monobit, "FIPS monobit");
        ui.checkbox(&mut s.poker, "FIPS poker");
        ui.checkbox(&mut s.runs, "FIPS runs");
        ui.checkbox(&mut s.long_run, "FIPS long runs");
        ui.checkbox(&mut s.spectral, "Spectral");
        ui.checkbox(&mut s.correlation, "Correlation");
        ui.checkbox(&mut s.compression, "Compression");
    });
}

/// Burp's live capture: re-issue the request in the background and collect
/// the token from each response until stopped (or 20,000 tokens).
fn start_live_capture(app: &mut App, e: net::HistEntry) {
    let Some(at) = TokenAt::chosen(app) else {
        app.sequencer.status =
            "choose where the token is (cookie, form field or custom location)".into();
        return;
    };
    let parts = crate::util::parse_http(&e.req_raw);
    let host = crate::util::get_header(&parts.headers, "Host").unwrap_or_default();
    if host.is_empty() {
        app.sequencer.status = "request has no Host header".into();
        return;
    }
    let (h, p) = net::split_h_p(&host, e.port);
    let req = crate::util::origin_form(&e.req_raw).into_owned();
    let https = e.https;
    let buf = std::sync::Arc::new(crate::sync::Mutex::new(Vec::new()));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let counts = std::sync::Arc::new((
        std::sync::atomic::AtomicUsize::new(0),
        std::sync::atomic::AtomicUsize::new(0),
    ));
    let outcome = std::sync::Arc::new(crate::sync::Mutex::new(None));
    app.sequencer.live_buf = Some(buf.clone());
    app.sequencer.live_stop = Some(stop.clone());
    let pause = PauseGate::default();
    app.sequencer.live_pause = Some(pause.clone());
    app.sequencer.live_counts = Some(counts.clone());
    app.sequencer.live_outcome = Some(outcome.clone());
    app.sequencer.samples.clear();
    app.sequencer.ignored = 0;
    app.sequencer.captured.clear();
    app.sequencer.samples_live = true;
    // A run of the tokens that were just cleared.
    app.sequencer.analysis = Default::default();
    app.sequencer.status = "live capture running".into();
    let shared = app.shared.clone();
    // Burp captures at most 20,000 tokens; fewer when the user asks.
    let limit = app.sequencer.capture_limit.clamp(100, 20_000);
    let settings = webprobe_core::tool_settings::get(&shared);
    let throttle = std::time::Duration::from_millis(settings.capture_throttle_ms);
    let threads = settings.capture_threads.max(1);
    let run = std::sync::Arc::new(CaptureRun {
        shared,
        host: h,
        port: p,
        https,
        request: req,
        at,
        limit,
        throttle,
        next_start: crate::sync::Mutex::new(std::time::Instant::now()),
        tokens: Default::default(),
        misses: Default::default(),
        failures: Default::default(),
        left: std::sync::atomic::AtomicUsize::new(threads),
        why: Default::default(),
        buf,
        stop,
        pause,
        counts,
        outcome,
    });
    for _ in 0..threads {
        let run = run.clone();
        webprobe_core::util::spawn_contained("tools", move || run.work());
    }
}

/// Failed requests in a row that end a live capture.
const MOST_FAILURES: usize = 5;

/// What the threads of one live capture share.
struct CaptureRun {
    shared: std::sync::Arc<net::Shared>,
    host: String,
    port: u16,
    https: bool,
    request: Vec<u8>,
    at: TokenAt,
    limit: usize,
    /// "Throttle between requests": the least time between two starts.
    throttle: std::time::Duration,
    next_start: crate::sync::Mutex<std::time::Instant>,
    tokens: std::sync::atomic::AtomicUsize,
    /// Responses in a row without a token.
    misses: std::sync::atomic::AtomicUsize,
    /// Requests in a row that failed.
    failures: std::sync::atomic::AtomicUsize,
    /// Threads still running; the last one publishes the outcome.
    left: std::sync::atomic::AtomicUsize,
    /// Why the first thread to stop did.
    why: crate::sync::Mutex<Option<String>>,
    buf: std::sync::Arc<crate::sync::Mutex<Vec<Vec<u8>>>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pause: PauseGate,
    counts: std::sync::Arc<(
        std::sync::atomic::AtomicUsize,
        std::sync::atomic::AtomicUsize,
    )>,
    outcome: std::sync::Arc<crate::sync::Mutex<Option<String>>>,
}

impl CaptureRun {
    fn work(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        let _tool = net::tool_scope("Sequencer");
        let why = self.collect();
        self.why.lock().get_or_insert(why);
        self.stop.store(true, SeqCst);
        if self.left.fetch_sub(1, SeqCst) == 1 {
            *self.outcome.lock() = self.why.lock().take();
        }
    }

    /// Send and take tokens until something ends the capture; says what.
    fn collect(&self) -> String {
        use std::sync::atomic::Ordering::SeqCst;
        let taken = || self.tokens.load(SeqCst).min(self.limit);
        loop {
            self.pause.wait_while_paused(&self.stop);
            if self.stop.load(SeqCst) {
                return format!("live capture stopped ({} tokens)", taken());
            }
            if taken() >= self.limit {
                return format!(
                    "live capture stopped: token limit reached ({} tokens)",
                    taken()
                );
            }
            if !self.throttle.is_zero() {
                let at = {
                    let mut next = self.next_start.lock();
                    let at = (*next).max(std::time::Instant::now());
                    *next = at + self.throttle;
                    at
                };
                self.pause.wait_until(at, &self.stop);
                if self.stop.load(SeqCst) {
                    continue;
                }
            }
            let up = net::send_to(
                &self.shared,
                &net::SendContext::capture(),
                net::SendTarget::new(&self.host, self.port, self.https),
                &self.request,
                None,
            );
            if let Some(err) = &up.error {
                self.counts.1.fetch_add(1, SeqCst);
                // One lost connection does not end a long capture; a target
                // that is gone does.
                let failed = self.failures.fetch_add(1, SeqCst) + 1;
                if failed >= MOST_FAILURES {
                    return format!(
                        "live capture stopped: {failed} requests in a row failed ({err})"
                    );
                }
                let pause = std::time::Duration::from_millis(200 * failed as u64);
                (self.pause).wait_until(std::time::Instant::now() + pause, &self.stop);
                continue;
            }
            self.failures.store(0, SeqCst);
            // Requests count successful sends; a failed send is an error,
            // not another request (#593).
            self.counts.0.fetch_add(1, SeqCst);
            if let Some(t) = up.resp.and_then(|r| self.at.token(&r)) {
                // A thread past the limit adds nothing.
                if self.tokens.fetch_add(1, SeqCst) < self.limit {
                    self.buf.lock().push(t);
                }
                self.misses.store(0, SeqCst);
            } else if self.misses.fetch_add(1, SeqCst) + 1 >= 20 {
                // A token location that never matches must not hammer the
                // target: give up after 20 consecutive misses.
                self.shared
                    .log("Sequencer live capture stopped: token not found in the responses");
                return "live capture stopped: token not found in the responses".to_string();
            }
        }
    }
}

/// The tokens as a text file: one per line, bytes as captured.
fn tokens_text(samples: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(samples.iter().map(|s| s.len() + 1).sum());
    for s in samples {
        out.extend_from_slice(s);
        out.push(b'\n');
    }
    out
}

/// The live capture's pause switch, shared with the capture thread.
#[derive(Clone, Default)]
pub struct PauseGate(std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);

impl PauseGate {
    pub fn paused(&self) -> bool {
        *self
            .0
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Pause or resume; a waiting capture thread is woken either way.
    pub fn set(&self, paused: bool) {
        *self
            .0
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = paused;
        self.0.1.notify_all();
    }

    /// Block until `at`, or until `stop` is set.
    pub fn wait_until(&self, at: std::time::Instant, stop: &std::sync::atomic::AtomicBool) {
        let mut paused = self
            .0
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            let left = at.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() || stop.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            paused = self
                .0
                .1
                .wait_timeout(paused, left.min(std::time::Duration::from_millis(200)))
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    /// Block while paused. Returns when resumed or when `stop` is set (the
    /// stop is looked at again at least five times a second, so a stop that
    /// did not notify is still seen).
    pub fn wait_while_paused(&self, stop: &std::sync::atomic::AtomicBool) {
        let mut paused = self
            .0
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *paused && !stop.load(std::sync::atomic::Ordering::SeqCst) {
            paused = self
                .0
                .1
                .wait_timeout(paused, std::time::Duration::from_millis(200))
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }
}

#[cfg(test)]
mod seq_tests {
    use super::*;
    use crate::extract_form::ExtractForm;

    #[test]
    fn tokens_are_saved_one_per_line() {
        assert_eq!(
            tokens_text(&[b"abc".to_vec(), b"de".to_vec()]),
            b"abc\nde\n"
        );
        assert!(tokens_text(&[]).is_empty());
    }

    /// A paused capture waits, and both Resume and Stop let it go on.
    #[test]
    fn the_pause_gate_holds_until_resume_or_stop() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let gate = PauseGate::default();
        // Not paused: returns at once.
        gate.wait_while_paused(&stop);
        for by_stop in [false, true] {
            gate.set(true);
            assert!(gate.paused());
            let (g, s) = (gate.clone(), stop.clone());
            let (tx, rx) = std::sync::mpsc::channel();
            let waiter = std::thread::spawn(move || {
                tx.send(()).ok();
                g.wait_while_paused(&s);
            });
            rx.recv().expect("the waiter started");
            assert!(!waiter.is_finished(), "paused: still waiting");
            if by_stop {
                stop.store(true, Ordering::SeqCst);
                gate.set(true);
            } else {
                gate.set(false);
            }
            waiter.join().expect("the waiter returned");
            stop.store(false, Ordering::SeqCst);
        }
    }

    /// #593: "requests" counts successful sends only; a send that fails at
    /// the transport level is an error, not another request.
    #[test]
    fn live_capture_counts_requests_on_success_only() {
        use std::io::{Read, Write};
        use std::sync::atomic::Ordering;
        // Three good token responses, then the listener goes away so the
        // next sends are refused: 3 successes, then the errors that end it.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let body = "token=abc123";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            for _ in 0..3 {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        s.set_read_timeout(Some(std::time::Duration::from_secs(2)))
                            .ok();
                        let mut buf = [0u8; 8192];
                        let _ = s.read(&mut buf);
                        let _ = s.write_all(resp.as_bytes());
                        let _ = s.shutdown(std::net::Shutdown::Write);
                    }
                    Err(_) => break,
                }
            }
            // The listener drops here: the next connect is refused.
        });

        let mut app = App::new(net::Shared::in_memory());
        // One thread, so the sends are in order.
        webprobe_core::tool_settings::set(
            &app.shared,
            webprobe_core::tool_settings::ToolSettings {
                capture_threads: 1,
                ..Default::default()
            },
        );
        app.sequencer.loc = 2;
        app.sequencer.custom = ExtractForm::of_regex("token=([a-z0-9]+)");
        let entry = net::HistEntry {
            host: "127.0.0.1".into(),
            port,
            https: false,
            req_raw: format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        };
        start_live_capture(&mut app, entry);
        let counts = app.sequencer.live_counts.clone().unwrap();
        wait_for_outcome(&app);
        assert_eq!(counts.1.load(Ordering::SeqCst), MOST_FAILURES, "errors");
        assert_eq!(
            counts.0.load(Ordering::SeqCst),
            3,
            "requests must count successful sends, not attempts"
        );
    }

    fn wait_for_outcome(app: &App) {
        let outcome = app.sequencer.live_outcome.clone().unwrap();
        // Windows takes 2 s to report a refused connection on the loopback,
        // and a capture ends after MOST_FAILURES of them.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while outcome.lock().is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(outcome.lock().is_some(), "capture thread did not finish");
    }

    /// Settings > Sequencer: the thread count sends that many requests at
    /// once, and the throttle spaces their starts.
    #[test]
    fn live_capture_uses_the_threads_and_the_throttle_set() {
        use std::io::{Read, Write};
        let run = |threads: usize, throttle: u64| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let (accepted_tx, accepted_rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                for stream in listener.incoming().take(3) {
                    let _ = accepted_tx.send(stream.unwrap());
                }
            });
            let answering = std::thread::spawn(move || {
                // Held until `threads` requests wait together.
                let mut together = 0;
                let mut held = Vec::new();
                for _ in 0..3 {
                    let Ok(s) = accepted_rx.recv_timeout(std::time::Duration::from_secs(2)) else {
                        break;
                    };
                    held.push(s);
                    if held.len() >= threads {
                        together = together.max(held.len());
                        for mut s in held.drain(..) {
                            let mut buf = [0u8; 4096];
                            let _ = s.read(&mut buf);
                            let _ = s.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\ntoken=abc",
                            );
                        }
                    }
                }
                together
            });
            let mut app = App::new(net::Shared::in_memory());
            webprobe_core::tool_settings::set(
                &app.shared,
                webprobe_core::tool_settings::ToolSettings {
                    capture_threads: threads,
                    capture_throttle_ms: throttle,
                    ..Default::default()
                },
            );
            app.sequencer.loc = 2;
            app.sequencer.custom = ExtractForm::of_regex("token=([a-z0-9]+)");
            let entry = net::HistEntry {
                host: "127.0.0.1".into(),
                port,
                req_raw: format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                    .into_bytes()
                    .into(),
                ..Default::default()
            };
            let started = std::time::Instant::now();
            start_live_capture(&mut app, entry);
            wait_for_outcome(&app);
            (answering.join().unwrap(), started.elapsed())
        };
        assert_eq!(run(3, 0).0, 3, "three requests in flight at once");
        let (_, elapsed) = run(1, 150);
        // Three answered and one refused: starts 150 ms apart.
        assert!(
            elapsed >= std::time::Duration::from_millis(400),
            "{elapsed:?}"
        );
    }

    /// "Ignore tokens whose length deviates by" N characters.
    #[test]
    fn the_length_deviation_set_decides_which_tokens_are_ignored() {
        let mut app = App::new(net::Shared::in_memory());
        webprobe_core::tool_settings::set(
            &app.shared,
            webprobe_core::tool_settings::ToolSettings {
                max_length_deviation: 1,
                ..Default::default()
            },
        );
        app.sequencer.ignore_abnormal = true;
        // The first token is an odd one, and so is one of those after it.
        for odd in [400, 1] {
            app.sequencer.samples.clear();
            add_sequencer_sample(&mut app, vec![b'x'; odd]);
            for length in [4, 5, 4, 4, 5, 4, 5, 4, 4] {
                add_sequencer_sample(&mut app, vec![b'a'; length]);
            }
            assert_eq!(app.sequencer.samples.len(), 10, "none is judged yet");
            for length in [4, 6, 5, 400, 4] {
                add_sequencer_sample(&mut app, vec![b'a'; length]);
            }
            assert_eq!(app.sequencer.samples.len(), 13);
            assert_eq!(app.sequencer.ignored, 2);
            assert!(app.sequencer.status.starts_with("Ignored 2 tokens"));
        }
    }

    /// #1883: the field is found whatever the order of its attributes.
    #[test]
    fn a_form_field_token_does_not_depend_on_the_attribute_order() {
        let page = r#"<input data-name="no" value='x>y' type=hidden name=csrf><INPUT NAME='other' value="a &amp; b"/><input name="empty">"#;
        let page = format!("HTTP/1.1 200 OK\r\n\r\n{page}");
        let page = page.as_bytes();
        assert_eq!(form_field_names(page), ["csrf", "other", "empty"]);
        let token = |name: &str| {
            let at = TokenAt::Field(name.into());
            at.token(page).map(|t| String::from_utf8(t).unwrap())
        };
        assert_eq!(token("csrf").as_deref(), Some("x>y"));
        assert_eq!(token("other").as_deref(), Some("a & b"));
        assert_eq!(token("empty").as_deref(), Some(""));
        assert_eq!(token("no"), None);
    }

    fn custom(form: &ExtractForm, response: &[u8]) -> Option<Vec<u8>> {
        TokenAt::Custom(TokenAt::custom(form.item())?).token(response)
    }

    #[test]
    fn regex_token_uses_the_first_capture_group() {
        let r = b"HTTP/1.1 200 OK\r\n\r\n{\"answer\":\"16\"}";
        for regex in [r#""answer":"([0-9]+)""#, "[0-9]+"] {
            let found = custom(&ExtractForm::of_regex(regex), r);
            assert_eq!(found, Some(b"16".to_vec()), "{regex}");
        }
        for nothing in ["", "([0-9]+"] {
            assert_eq!(custom(&ExtractForm::of_regex(nothing), r), None);
        }
    }

    /// A token in a header, such as a code in the address of a redirection.
    #[test]
    fn a_custom_token_can_be_in_a_header() {
        let r = b"HTTP/1.1 302 Found\r\nLocation: /cb?code=a\xe91&s=2\r\n\r\ncode=no&";
        let form = ExtractForm {
            start_expr: "code=".into(),
            end_expr: "&".into(),
            ..ExtractForm::default()
        };
        assert_eq!(custom(&form, r), Some(b"a\xe91".to_vec()));
        assert_eq!(
            custom(&ExtractForm::default(), r),
            None,
            "nothing filled in"
        );
    }

    /// The cookie a browser keeps: the last one of exactly that name that has
    /// a value.
    #[test]
    fn a_cookie_set_twice_is_the_last_one() {
        let r = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=old; Path=/\r\nset-cookie: SID=other\r\nSet-Cookie: sid=new; Path=/\r\nSet-Cookie: sid=; Path=/admin\r\n\r\n";
        let token = |name: &str| TokenAt::Cookie(name.into()).token(r);
        assert_eq!(token("sid"), Some(b"new".to_vec()));
        assert_eq!(token("SID"), Some(b"other".to_vec()));
        assert_eq!(token("Sid"), None);
    }
}

#[cfg(test)]
mod location_tests {
    use super::default_location;

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_missing_cookie_falls_back_to_a_field_then_custom() {
        assert_eq!(default_location(0, &[], &names(&["csrf"])), 1);
        assert_eq!(default_location(0, &[], &[]), 2);
        assert_eq!(default_location(1, &names(&["sid"]), &[]), 0);
    }

    #[test]
    fn a_choice_the_response_supports_is_kept() {
        assert_eq!(default_location(0, &names(&["sid"]), &[]), 0);
        assert_eq!(default_location(1, &[], &names(&["csrf"])), 1);
        assert_eq!(default_location(2, &names(&["sid"]), &names(&["csrf"])), 2);
    }
}
