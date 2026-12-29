//! Proxy > DOM Invader (#2147): the switch, the canary, and what the script
//! in the launched browser found: for each page, the sources that hold the
//! canary and the sinks it reached.
//!
//! The work is done in `webprobe_browser::dom_invader`. Nothing here runs
//! while the tab is not on screen.

use std::sync::Arc;

use eframe::egui::{self, RichText, Ui, text::LayoutJob};
use webprobe_active_checks::checks as scanner;
use webprobe_core::net::{HistEntry, Shared};
use webprobe_core::sync::Mutex;

use webprobe_browser::dom_invader::{
    self as invader, DataKind, Finding, Kind, Message, Results, Visit,
};

use crate::{theme, ui_prefs};

/// What the tab remembers between frames.
#[derive(Default)]
struct View {
    /// The results as they were at `revision`.
    results: Results,
    revision: Option<u64>,
    /// The page whose results are shown, unless the newest one is followed.
    visit: Option<u64>,
    /// "Follow the browser" is off.
    stay: bool,
    /// The selected result of the page.
    finding: usize,
    /// The canary as it is being typed; it is used once it is valid.
    canary: Option<String>,
    /// "Messages" is chosen, not "Sources and sinks".
    messages: bool,
    /// The selected message of the page.
    message: usize,
    /// The message being changed to be sent again: its key, the data and
    /// the origin as typed.
    edit: Option<(u64, String, String)>,
}

webprobe_core::net::tool_slot!(
    /// The DOM Invader tab's view state.
    ViewSlot(Mutex<View>)
);

/// What a click asks of the rest of the program.
pub(crate) enum Action {
    OpenBrowser,
    /// "Send to": the command, and a request for the document's address.
    Send(&'static str, Box<HistEntry>),
}

/// What was clicked in the tab.
enum Click {
    OpenBrowser,
    /// "Send to": the command and the document's address.
    Send(&'static str, String),
}

/// Put the user's DOM Invader settings in force. A canary is made when
/// there is none and it is needed: DOM Invader is on, or the tab that shows
/// the canary is on screen (`shown`). Off and unseen, nothing is written.
pub(crate) fn apply_prefs(shared: &Shared, shown: bool) {
    let (on, mut canary, clobbering) = ui_prefs::with(|p| {
        let tools = &p.tools;
        (
            tools.dom_invader,
            tools.dom_invader_canary.clone(),
            tools.dom_invader_clobbering,
        )
    });
    if (on || shown) && !invader::valid_canary(&canary) {
        canary = invader::new_canary();
        let made = canary.clone();
        ui_prefs::update(|p| p.tools.dom_invader_canary = made);
    }
    let settings = invader::Settings {
        on,
        canary,
        clobbering,
    };
    invader::set(shared, settings);
}

/// The vulnerability class a sink belongs to, from the scanner's tables.
fn family(sink: &str) -> &'static str {
    let families: [(&[&str], &str); 13] = [
        (scanner::DOM_XSS_SINKS, "Cross-site scripting"),
        (scanner::DOM_JS_INJECTION_SINKS, "JavaScript injection"),
        (scanner::DOM_OPEN_REDIRECTION_SINKS, "Open redirection"),
        (scanner::DOM_LINK_MANIPULATION_SINKS, "Link manipulation"),
        (
            scanner::DOM_COOKIE_MANIPULATION_SINKS,
            "Cookie manipulation",
        ),
        (
            scanner::DOM_DOCUMENT_DOMAIN_SINKS,
            "Document domain manipulation",
        ),
        (
            scanner::DOM_WEBSOCKET_POISONING_SINKS,
            "WebSocket address poisoning",
        ),
        (scanner::DOM_AJAX_HEADER_SINKS, "Ajax request manipulation"),
        (
            scanner::DOM_STORAGE_MANIPULATION_SINKS,
            "Web storage manipulation",
        ),
        (
            scanner::DOM_JSON_INJECTION_SINKS,
            "Client-side JSON injection",
        ),
        (
            scanner::DOM_XPATH_INJECTION_SINKS,
            "Client-side XPath injection",
        ),
        (
            scanner::DOM_DATA_MANIPULATION_SINKS,
            "DOM data manipulation",
        ),
        (scanner::DOM_WEB_MESSAGE_SINKS, "Web message manipulation"),
    ];
    (families.iter())
        .find(|(sinks, _)| sinks.contains(&sink))
        .map_or("", |(_, name)| name)
}

/// The newest item of the history for the address of `plain`: the request
/// the browser itself sent for the document, with its cookies and headers,
/// and the response it got. None when the history has no such item (it was
/// cleared, or the document came from the browser's cache).
fn browsers_request(shared: &Shared, plain: &HistEntry) -> Option<HistEntry> {
    let newest = (shared.history.shot().rows())
        .filter(|row| {
            (row.port, row.https) == (plain.port, plain.https)
                && row.host().eq_ignore_ascii_case(&plain.host)
                && row.path() == plain.path
        })
        .map(|row| row.id)
        .last()?;
    shared.history.get(newest)
}

/// A GET request for `url`, as a history item the "send to" commands take.
/// None for an address that is not http or https.
fn request_for(url: &str) -> Option<HistEntry> {
    let (https, rest) = match url.split_once("://")? {
        ("https", rest) => (true, rest),
        ("http", rest) => (false, rest),
        _ => return None,
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, path) = match rest.find(['/', '?']) {
        Some(at) if rest[at..].starts_with('/') => (&rest[..at], rest[at..].to_string()),
        Some(at) => (&rest[..at], format!("/{}", &rest[at..])),
        None => (rest, "/".to_string()),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let default = if https { 443 } else { 80 };
    // An IPv6 address is in brackets, and has colons of its own.
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (host, port.parse().ok()?),
        _ => (authority, default),
    };
    if host.is_empty() || path.contains(['\r', '\n', ' ']) || host.contains(['\r', '\n', ' ']) {
        return None;
    }
    let request = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    Some(HistEntry {
        method: "GET".into(),
        host: host.trim_matches(['[', ']']).to_string(),
        port,
        https,
        path,
        req_raw: request.into(),
        ..HistEntry::default()
    })
}

/// `text` in the code font with every `mark` in it set off.
fn marked(text: &str, mark: &str, size: f32) -> LayoutJob {
    let font = egui::FontId::monospace(size);
    let plain = egui::TextFormat::simple(font.clone(), theme::ink());
    let lit = egui::TextFormat {
        background: theme::editor_colours().search_highlight,
        ..egui::TextFormat::simple(font, theme::ink())
    };
    let mut job = LayoutJob::default();
    let mut rest = text;
    while !mark.is_empty()
        && let Some(at) = rest.find(mark)
    {
        job.append(&rest[..at], 0.0, plain.clone());
        job.append(mark, 0.0, lit.clone());
        rest = &rest[at + mark.len()..];
    }
    job.append(rest, 0.0, plain);
    job
}

fn dim(text: impl Into<String>) -> RichText {
    RichText::new(text).size(12.5).color(theme::ink_dim())
}

/// A line that warns, with its sign.
fn warning(ui: &mut Ui, text: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(theme::icon::WARNING).color(theme::warn()));
        ui.label(RichText::new(text).size(12.5).color(theme::ink()));
    });
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Sink => "Sink",
        Kind::Source => "Source",
        Kind::Pollution => "Pollution",
        Kind::Gadget => "Gadget",
        Kind::Clobber => "Clobbering",
    }
}

fn kind_colour(kind: Kind) -> egui::Color32 {
    match kind {
        Kind::Source => theme::accent(),
        _ => theme::bad(),
    }
}

/// What a result is, in a few words.
fn class_of(finding: &Finding, canary: &str) -> String {
    match finding.kind {
        Kind::Sink => family(&finding.name).to_string(),
        Kind::Source if finding.stack.is_empty() => "holds the canary".into(),
        Kind::Source => "read by the page".into(),
        Kind::Pollution => "the address wrote this property".into(),
        Kind::Gadget => {
            let mark = format!("{canary}{}", invader::GADGET_MARK);
            let after = finding.value.split(&mark).nth(1).unwrap_or("");
            let property = after.split('-').next().unwrap_or("");
            format!("reached by the polluted property \"{property}\"")
        }
        Kind::Clobber => "was given an element, not text".into(),
    }
}

/// The address of `url` with a query or a fragment that tries to write the
/// property `canary` to `Object.prototype`.
fn pollution_address(url: &str, canary: &str, in_query: bool) -> String {
    let (address, fragment) = url.split_once('#').unwrap_or((url, ""));
    let attempt = format!("__proto__[{canary}]={canary}");
    if !in_query {
        return format!("{address}#{attempt}");
    }
    let joint = if address.contains('?') { '&' } else { '?' };
    let fragment = if fragment.is_empty() {
        String::new()
    } else {
        format!("#{fragment}")
    };
    format!("{address}{joint}{attempt}{fragment}")
}

/// "1 sink", "2 sinks".
fn count(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// The time of `at_ms`, as the user's other tables show it.
fn clock(at_ms: u64) -> String {
    crate::timefmt::display_time(at_ms / 1000)
}

impl View {
    /// The page on show: the chosen one, or the newest.
    fn shown(&self) -> Option<&Visit> {
        let chosen = (self.stay.then_some(self.visit).flatten())
            .and_then(|id| self.results.visits.iter().find(|v| v.id == id));
        chosen.or_else(|| self.results.visits.back())
    }

    /// The switch, the canary and the state of the connection.
    fn top(&mut self, shared: &Shared, ui: &mut Ui) -> Option<Click> {
        let mut action = None;
        let settings = invader::settings(shared);
        ui.horizontal(|ui| {
            let mut on = settings.on;
            let switch = ui
                .add_enabled(invader::SUPPORTED, egui::Checkbox::new(&mut on, RichText::new("DOM Invader").strong()))
                .on_hover_text("Watch where the canary goes in the pages of the browser WebProbe opens. Only pages in the target scope are watched. In a watched page, eval runs in the global scope: a page that needs eval to see the local names of a function can behave differently.");
            if switch.changed() {
                ui_prefs::update(|p| p.tools.dom_invader = on);
                apply_prefs(shared, true);
            }
            ui.add_space(14.0);
            ui.label(dim("Canary"));
            let text = self.canary.get_or_insert_with(|| settings.canary.clone());
            let field = egui::TextEdit::singleline(text)
                .font(egui::FontId::monospace(theme::mono_size()))
                .desired_width(170.0);
            let edited = ui.add(field).on_hover_text(
                "The text DOM Invader follows. Put it into a form field or an address; pages that are loaded after a change follow the new one.",
            );
            let valid = invader::valid_canary(text);
            if edited.changed() && valid {
                let new = text.clone();
                ui_prefs::update(|p| p.tools.dom_invader_canary = new);
                apply_prefs(shared, true);
            }
            if ui.button("Copy").on_hover_text("Copy the canary").clicked() {
                ui.ctx().copy_text(settings.canary.clone());
                crate::feedback::toast(crate::feedback::Level::Info, "The canary is copied");
            }
            if ui.button("New").on_hover_text("Make a new random canary").clicked() {
                let new = invader::new_canary();
                self.canary = Some(new.clone());
                ui_prefs::update(|p| p.tools.dom_invader_canary = new);
                apply_prefs(shared, true);
            }
            if !valid {
                ui.label(RichText::new("4 to 64 letters, digits, - or _").size(12.5).color(theme::bad()));
            }
            ui.add_space(10.0);
            let mut clobbering = settings.clobbering;
            let tip = "Also report a sink that is given an element of the page where it expects text: the sign of DOM clobbering. Pages that are loaded after the change follow it.";
            if ui.checkbox(&mut clobbering, "DOM clobbering").on_hover_text(tip).changed() {
                ui_prefs::update(|p| p.tools.dom_invader_clobbering = clobbering);
                apply_prefs(shared, true);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let open = format!("{}  Open browser", theme::icon::GLOBE);
                if ui.button(open).clicked() {
                    action = Some(Click::OpenBrowser);
                }
                let status = invader::status(shared);
                let (text, colour) = match (settings.on, status.connected) {
                    (false, _) => ("Off".to_string(), theme::ink_dim()),
                    (true, 0) => ("Not connected to a browser".to_string(), theme::warn()),
                    (true, _) => ("Connected to the browser".to_string(), theme::good()),
                };
                ui.label(RichText::new(text).size(12.5).color(colour));
            });
        });
        ui.add_space(2.0);
        if !invader::SUPPORTED {
            warning(ui, "DOM Invader is not available on Windows yet.");
        } else if settings.on && invader::status(shared).connected == 0 {
            warning(
                ui,
                "Open the browser from here. A browser that was opened while DOM Invader was off has to be closed first: the connection is made when the browser starts.",
            );
        } else if settings.on && !shared.scope.lock().has_includes() {
            warning(
                ui,
                "The target scope is empty, so no page is watched. Add the site to the scope (Target > Scope) and load the page again.",
            );
        } else {
            let watching = invader::status(shared).watching;
            let text = if settings.on && !watching.is_empty() {
                format!("Last page in scope: {watching}")
            } else {
                "Type the canary into a field or an address of a page in scope. The places that hold it and the calls it reaches are listed here.".to_string()
            };
            ui.add(egui::Label::new(dim(text)).truncate());
        }
        action
    }

    /// The pages, newest first.
    fn pages(&mut self, shared: &Shared, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Pages").strong().color(theme::ink()));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .button("Clear")
                    .on_hover_text("Forget all results")
                    .clicked()
                {
                    invader::clear(shared);
                    self.visit = None;
                }
                let mut follow = !self.stay;
                let tip = "Show the page that was loaded last";
                if ui
                    .checkbox(&mut follow, "Follow the browser")
                    .on_hover_text(tip)
                    .changed()
                {
                    self.stay = !follow;
                    self.visit = self.shown().map(|v| v.id);
                }
            });
        });
        ui.add_space(2.0);
        let shown = self.shown().map(|v| v.id);
        let mut pick = None;
        egui::ScrollArea::vertical()
            .id_salt("dom_invader_pages")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for visit in self.results.visits.iter().rev() {
                    let sinks = visit
                        .findings
                        .iter()
                        .filter(|f| f.kind != Kind::Source)
                        .count();
                    let sources = visit.findings.len() - sinks;
                    let odd = visit.forged > 0;
                    let mut line = LayoutJob::default();
                    let small = egui::FontId::proportional(12.5);
                    let faint = egui::TextFormat::simple(small.clone(), theme::ink_dim());
                    line.append(&format!("{}  ", clock(visit.at_ms)), 0.0, faint.clone());
                    line.append(
                        &visit.url,
                        0.0,
                        egui::TextFormat::simple(small.clone(), theme::ink()),
                    );
                    let counts =
                        format!("\n{}, {}", count(sinks, "sink"), count(sources, "source"));
                    line.append(&counts, 0.0, faint);
                    let warn = egui::TextFormat::simple(small, theme::warn());
                    if odd {
                        line.append("  ·  sent results of its own", 0.0, warn.clone());
                    }
                    if visit.missed {
                        line.append("  ·  not watched: reload it", 0.0, warn);
                    }
                    line.wrap.max_rows = 2;
                    line.wrap.break_anywhere = true;
                    let row = egui::Button::selectable(shown == Some(visit.id), line);
                    let left = egui::Layout::top_down_justified(egui::Align::LEFT);
                    let row = ui.with_layout(left, |ui| ui.add(row)).inner;
                    if row.on_hover_text(&visit.url).clicked() {
                        pick = Some(visit.id);
                    }
                }
                if self.results.visits.is_empty() {
                    ui.add_space(12.0);
                    ui.label(dim("No page has shown the canary yet."));
                }
            });
        if let Some(id) = pick {
            self.visit = Some(id);
            self.stay = true;
            self.finding = 0;
        }
    }

    /// The results of the page on show, and the selected one in full.
    fn findings(&mut self, shared: &Shared, canary: &str, ui: &mut Ui) -> Option<Click> {
        let Some(visit) = self.shown().cloned() else {
            ui.add_space(ui.available_height() * 0.3);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("Nothing found yet").strong().size(16.0).color(theme::ink()));
                ui.label(dim("Results appear here as soon as a page in scope does something with the canary."));
            });
            return None;
        };
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let polluted = visit.findings.iter().any(|f| f.kind == Kind::Pollution);
                let tip = "Load this page once more with marked properties on Object.prototype, and list the sinks that take one. Enabled when the page was seen to pollute the prototype. The page's request is sent again.";
                let gadgets = ui.add_enabled(polluted, egui::Button::new("Look for gadgets"));
                if gadgets.on_hover_text(tip).on_disabled_hover_text(tip).clicked() {
                    invader::look_for_gadgets(shared, visit.id);
                }
                ui.menu_button("Pollution test", |ui| {
                    ui.label(dim("Copy this page's address with a try to pollute the prototype"));
                    for (label, in_query) in [("In the query", true), ("In the fragment", false)] {
                        if ui.button(label).clicked() {
                            ui.ctx().copy_text(pollution_address(&visit.url, canary, in_query));
                            ui.close();
                        }
                    }
                });
                let notice = invader::resend_notice(shared);
                if !notice.is_empty() && !self.messages {
                    ui.label(RichText::new(notice).size(12.5).color(theme::warn()));
                }
                let url = RichText::new(&visit.url).strong().color(theme::ink());
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.add(egui::Label::new(url).truncate());
                });
            });
        });
        if visit.forged > 0 {
            let many = if visit.forged >= 1000 {
                "1000 times or more".to_string()
            } else {
                count(visit.forged as usize, "time")
            };
            warning(
                ui,
                &format!(
                    "This page called WebProbe's reporting function itself ({many}). Nothing it sent that way is shown, and none of it is a result."
                ),
            );
        }
        if visit.not_taken > 0 {
            let left_out = count(visit.not_taken as usize, "report");
            warning(
                ui,
                &format!(
                    "{left_out} left out: not from a document WebProbe had checked before it started. Load the page again."
                ),
            );
        }
        if visit.missed {
            warning(
                ui,
                "This page had loaded before it could be watched. Reload it to watch it.",
            );
        }
        if visit.cut_short {
            warning(
                ui,
                "A document reports at most 300 results. This page had more.",
            );
        }
        let labels = [
            format!("Sources and sinks ({})", visit.findings.len()),
            format!("Messages ({})", visit.messages.len()),
        ];
        let labels = [labels[0].as_str(), labels[1].as_str()];
        let chosen = usize::from(self.messages);
        if let Some(tab) = crate::msgpane::underline_tabs(ui, &labels, chosen, 13.0) {
            self.messages = tab == 1;
        }
        ui.add_space(4.0);
        if self.messages {
            self.message_pane(shared, &visit, canary, ui);
            return None;
        }
        self.finding = self.finding.min(visit.findings.len().saturating_sub(1));
        let mut action = None;
        if let Some(finding) = visit.findings.get(self.finding) {
            egui::Panel::bottom("dom_invader_detail")
                .resizable(true)
                .default_size(230.0)
                .size_range(120.0..=520.0)
                .show(ui, |ui| action = detail(finding, canary, ui));
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::default())
            .show(ui, |ui| {
                egui::ScrollArea::both()
                    .id_salt("dom_invader_findings")
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.table(&visit, canary, ui));
            });
        action
    }

    /// The web messages of the page, and the selected one with the fields
    /// to change it and send it again.
    fn message_pane(&mut self, shared: &Shared, visit: &Visit, canary: &str, ui: &mut Ui) {
        if visit.messages.is_empty() {
            ui.label(dim(
                "No document of this page has got a web message (postMessage).",
            ));
            return;
        }
        self.message = self.message.min(visit.messages.len() - 1);
        let message = &visit.messages[self.message];
        egui::Panel::bottom("dom_invader_message")
            .resizable(true)
            .default_size(260.0)
            .size_range(160.0..=520.0)
            .show(ui, |ui| self.message_detail(shared, message, ui));
        egui::CentralPanel::default()
            .frame(egui::Frame::default())
            .show(ui, |ui| {
                egui::ScrollArea::both()
                    .id_salt("dom_invader_messages")
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.message_table(visit, canary, ui));
            });
    }

    fn message_table(&mut self, visit: &Visit, canary: &str, ui: &mut Ui) {
        egui::Grid::new("dom_invader_message_grid")
            .striped(true)
            .spacing([18.0, 5.0])
            .show(ui, |ui| {
                for title in ["Time", "From", "Sent by", "Data", "The page read"] {
                    let head = RichText::new(title).size(12.0).strong();
                    ui.label(head.color(theme::ink_dim()));
                }
                ui.end_row();
                for (at, message) in visit.messages.iter().enumerate() {
                    let time = RichText::new(clock(message.at_ms)).size(12.5);
                    if ui.selectable_label(at == self.message, time).clicked() {
                        self.message = at;
                    }
                    ui.label(dim(&message.origin));
                    let by = if message.trusted {
                        message.source.as_str()
                    } else {
                        "a script, as an event"
                    };
                    ui.label(dim(by));
                    let short = one_line(&message.data, canary, 70);
                    ui.label(marked(&short, canary, theme::mono_size()));
                    let (text, colour) = read_text(message);
                    ui.label(RichText::new(text).size(12.5).color(colour));
                    ui.end_row();
                }
            });
    }

    fn message_detail(&mut self, shared: &Shared, message: &Message, ui: &mut Ui) {
        ui.add_space(4.0);
        if (self.edit.as_ref()).is_none_or(|(key, ..)| *key != message.key) {
            self.edit = Some((message.key, message.data.clone(), message.origin.clone()));
        }
        let Some((_, data, origin)) = self.edit.as_mut() else {
            return;
        };
        let (text, colour) = read_text(message);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Message").strong().color(theme::ink()));
            ui.label(dim(format!("to {}", message.frame_url)));
        });
        ui.label(
            RichText::new(format!("The page read: {text}"))
                .size(12.5)
                .color(colour),
        );
        if message.length > message.data.chars().count() {
            let kept = format!(
                "Only the first 4000 of {} characters are kept.",
                message.length
            );
            ui.label(dim(kept));
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(dim("Origin"));
            let field = egui::TextEdit::singleline(origin)
                .font(egui::FontId::monospace(theme::mono_size()))
                .desired_width(320.0);
            ui.add(field)
                .on_hover_text("Where the message says it comes from when it is sent again");
            let can = message.kind != DataKind::Other;
            let send = ui.add_enabled(can, egui::Button::new("Send again")).on_hover_text(
                "Give the document this message again, with the data and the origin as they stand here. It arrives as an event a script made (isTrusted is false).",
            );
            if send.clicked() {
                invader::resend(shared, message.key, data, message.kind, origin);
            }
            let tip = "Put the canary at the end of the text, or of every text value of the JSON, to see which parts of a message reach a sink. Nothing is sent until \"Send again\" is pressed.";
            let marked = ui.add_enabled(can, egui::Button::new("Add the canary"));
            if marked.on_hover_text(tip).clicked() {
                let canary = invader::settings(shared).canary;
                *data = with_canary(data, message.kind, &canary);
            }
            let notice = invader::resend_notice(shared);
            if !notice.is_empty() {
                ui.label(RichText::new(notice).size(12.5).color(theme::warn()));
            }
        });
        let label = match message.kind {
            DataKind::Text => "Data (text)",
            DataKind::Json => "Data (JSON)",
            DataKind::Other => {
                "Data: not text or JSON, so it is not shown and cannot be sent again"
            }
        };
        ui.label(dim(label));
        egui::ScrollArea::vertical()
            .id_salt("dom_invader_message_data")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(data)
                        .font(egui::FontId::monospace(theme::mono_size()))
                        .desired_width(f32::INFINITY)
                        .desired_rows(5),
                );
            });
    }

    fn table(&mut self, visit: &Visit, canary: &str, ui: &mut Ui) {
        if visit.findings.is_empty() {
            ui.label(dim("No source or sink of this page has shown the canary."));
            return;
        }
        let head = |ui: &mut Ui, text: &str| {
            ui.label(
                RichText::new(text)
                    .size(12.0)
                    .strong()
                    .color(theme::ink_dim()),
            );
        };
        egui::Grid::new("dom_invader_grid")
            .striped(true)
            .spacing([18.0, 5.0])
            .show(ui, |ui| {
                for title in ["Kind", "Where", "Class", "Value", "Document"] {
                    head(ui, title);
                }
                ui.end_row();
                for (at, finding) in visit.findings.iter().enumerate() {
                    let (kind, colour) = (kind_name(finding.kind), kind_colour(finding.kind));
                    let chosen = at == self.finding;
                    let name = RichText::new(&finding.name)
                        .monospace()
                        .size(theme::mono_size());
                    ui.label(RichText::new(kind).size(12.5).strong().color(colour));
                    if ui.selectable_label(chosen, name).clicked() {
                        self.finding = at;
                    }
                    ui.label(dim(class_of(finding, canary)));
                    let short: String = one_line(&finding.value, canary, 90);
                    let value = ui.add(
                        egui::Label::new(marked(&short, canary, theme::mono_size()))
                            .sense(egui::Sense::click()),
                    );
                    if value.clicked() {
                        self.finding = at;
                    }
                    let document =
                        if finding.frame_url.split('#').next() == visit.url.split('#').next() {
                            "the page".to_string()
                        } else {
                            format!("frame {}", finding.frame_url)
                        };
                    ui.add(egui::Label::new(dim(document)).truncate());
                    ui.end_row();
                }
            });
    }
}

/// `data` with the canary at the end of each text in it: of the whole text,
/// or of every text value of JSON, however deep. Names of JSON members and
/// values that are not text stay, and so does a text that has the canary
/// already. JSON that cannot be read is returned as it is.
fn with_canary(data: &str, kind: DataKind, canary: &str) -> String {
    match kind {
        DataKind::Text if data.contains(canary) => data.to_string(),
        DataKind::Text => format!("{data}{canary}"),
        DataKind::Json if serde_json::from_str::<serde_json::Value>(data).is_ok() => {
            json_with_canary(data, canary)
        }
        _ => data.to_string(),
    }
}

/// [`with_canary`] for JSON that reads: the text is kept as it is written,
/// with its order and spacing, and only the text values get longer.
fn json_with_canary(json: &str, canary: &str) -> String {
    let mut out = String::with_capacity(json.len() + 64);
    let mut rest = json;
    while let Some(start) = rest.find('"') {
        // The end of this text: the next quote that is not escaped.
        let mut end = start + 1;
        let bytes = rest.as_bytes();
        while end < bytes.len() && bytes[end] != b'"' {
            end += if bytes[end] == b'\\' { 2 } else { 1 };
        }
        let end = end.min(rest.len());
        let after = rest[(end + 1).min(rest.len())..].trim_start();
        // A text before a colon is the name of a member.
        let value = !after.starts_with(':');
        out.push_str(&rest[..end]);
        if value && !rest[start..end].contains(canary) {
            out.push_str(canary);
        }
        rest = &rest[end..];
        if let Some(closed) = rest.strip_prefix('"') {
            out.push('"');
            rest = closed;
        }
    }
    out.push_str(rest);
    out
}

/// Which parts of `message` the page's handlers read, and the colour that
/// says whether that is a warning.
fn read_text(message: &Message) -> (String, egui::Color32) {
    let Some(read) = message.read else {
        return ("not known yet".into(), theme::ink_dim());
    };
    if message.listeners == 0 && !read.data {
        return ("nothing: the page has no handler".into(), theme::ink_dim());
    }
    let parts: Vec<&str> = [
        (read.data, "data"),
        (read.origin, "origin"),
        (read.source, "source"),
    ]
    .iter()
    .filter_map(|(was, name)| was.then_some(*name))
    .collect();
    match (read.data, read.origin) {
        // The handler used what came without asking who sent it.
        (true, false) => (
            format!("{}, and never the origin", parts.join(", ")),
            theme::warn(),
        ),
        _ if parts.is_empty() => ("nothing".into(), theme::ink_dim()),
        _ => (parts.join(", "), theme::ink_dim()),
    }
}

/// About `width` characters of `value` around the canary, on one line.
fn one_line(value: &str, canary: &str, width: usize) -> String {
    let flat: String = (value.chars())
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let at = flat.find(canary).unwrap_or(0);
    let before = flat[..at].chars().count();
    let skip = before.saturating_sub(width / 3);
    let mut short: String = flat.chars().skip(skip).take(width).collect();
    if skip > 0 {
        short.insert(0, '…');
    }
    if flat.chars().count() > skip + width {
        short.push('…');
    }
    short
}

/// One result in full: the value around the canary, the call stack, and the
/// "send to" commands.
fn detail(finding: &Finding, canary: &str, ui: &mut Ui) -> Option<Click> {
    let mut action = None;
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        let kind = kind_name(finding.kind);
        ui.label(
            RichText::new(format!("{kind}  {}", finding.name))
                .strong()
                .color(theme::ink()),
        );
        ui.label(dim(clock(finding.at_ms)));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.menu_button("Send to", |ui| {
                let tip = "The request the browser sent for this document, from the history; a plain GET for its address when the history has none";
                for (label, command) in [
                    ("Repeater", "repeater"),
                    ("Intruder", "intruder"),
                    ("Organizer", "organizer"),
                ] {
                    if ui.button(label).on_hover_text(tip).clicked() {
                        action = Some(Click::Send(command, finding.frame_url.clone()));
                        ui.close();
                    }
                }
            });
            ui.menu_button("Copy", |ui| {
                let stack = invader::page_frames(&finding.stack).join("\n");
                for (label, text) in [
                    ("Value", finding.value.clone()),
                    ("Call stack", stack),
                    ("Address", finding.frame_url.clone()),
                ] {
                    if ui.button(label).clicked() {
                        ui.ctx().copy_text(text);
                        ui.close();
                    }
                }
            });
        });
    });
    egui::ScrollArea::vertical()
        .id_salt("dom_invader_detail_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let shown = finding.value.chars().count();
            let part = if finding.offset > 0 || finding.length > shown {
                format!(
                    "Value: characters {} to {} of {}",
                    finding.offset + 1,
                    finding.offset + shown,
                    finding.length.max(finding.offset + shown)
                )
            } else {
                "Value".to_string()
            };
            ui.label(dim(part));
            let mut value = marked(&finding.value, canary, theme::mono_size());
            value.wrap.max_width = ui.available_width();
            value.wrap.break_anywhere = true;
            ui.add(egui::Label::new(value).selectable(true));
            ui.add_space(6.0);
            let frames = invader::page_frames(&finding.stack);
            if frames.is_empty() {
                let why = match finding.kind {
                    Kind::Source => "No call stack: the source holds the canary, and the page was not seen reading it.",
                    Kind::Pollution => "No call stack: the property was found after it was written.",
                    _ => "No call stack: the page formats its own stacks, so none was taken.",
                };
                ui.label(dim(why));
            } else {
                ui.label(dim("Call stack, innermost first"));
                for frame in frames {
                    let line = RichText::new(frame).monospace().size(theme::mono_size());
                    ui.add(egui::Label::new(line.color(theme::ink())).selectable(true));
                }
            }
        });
    action
}

/// The DOM Invader tab. What the caller has to do for a click, if anything.
pub(crate) fn show(shared: &Arc<Shared>, ui: &mut Ui) -> Option<Action> {
    let slot: ViewSlot = shared.tool_state.get_or_insert();
    let mut view = slot.lock();
    let revision = invader::revision(shared);
    if view.revision != Some(revision) {
        view.results = invader::results(shared);
        view.revision = Some(revision);
    }
    if !invader::valid_canary(&invader::settings(shared).canary) {
        // The first look at the tab: the saved settings are not in force
        // yet, and there may be no canary.
        apply_prefs(shared, true);
    }
    let settings = invader::settings(shared);
    if settings.on && invader::status(shared).connected > 0 {
        // Results come from another thread; look again soon, but only
        // while this tab is on screen.
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(400));
    }
    let mut click = view.top(shared, ui);
    ui.add_space(4.0);
    ui.separator();
    egui::Panel::left("dom_invader_pages")
        .resizable(true)
        .default_size(330.0)
        .size_range(220.0..=620.0)
        .show(ui, |ui| view.pages(shared, ui));
    egui::CentralPanel::default()
        .frame(egui::Frame::default().inner_margin(egui::Margin::symmetric(8, 4)))
        .show(ui, |ui| {
            let found = view.findings(shared, &settings.canary, ui);
            click = click.take().or(found);
        });
    match click? {
        Click::OpenBrowser => Some(Action::OpenBrowser),
        Click::Send(command, url) => {
            let request = request_for(&url)
                .map(|plain| browsers_request(shared, &plain).unwrap_or(plain))
                .map(|entry| Action::Send(command, Box::new(entry)));
            if request.is_none() {
                let warn = crate::feedback::Level::Warn;
                crate::feedback::toast(warn, "This address cannot be made into a request");
            }
            request
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One vocabulary: every sink the browser script can report is a sink
    /// of one of the scanner's DOM checks, so it has a class here.
    #[test]
    fn every_sink_of_the_script_is_one_the_scanner_knows() {
        for sink in invader::SINKS {
            assert!(
                !family(sink).is_empty(),
                "{sink} is in no table of the scanner's DOM checks"
            );
        }
        assert_eq!(family("element.innerHTML"), "Cross-site scripting");
        assert_eq!(family("eval"), "JavaScript injection");
        assert_eq!(family("no.such.sink"), "");
    }

    /// The texts the tab paints after three frames.
    fn texts(shared: &Arc<Shared>) -> Vec<String> {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1440.0, 900.0));
        let mut texts = Vec::new();
        for _ in 0..3 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| drop(show(shared, ui)));
            texts.clear();
            for clipped in &out.shapes {
                if let egui::epaint::Shape::Text(text) = &clipped.shape {
                    texts.push(text.galley.text().to_string());
                }
            }
            out.drop_without_applying_deltas();
        }
        texts
    }

    /// The tab is off at first and has a canary; a page's results are shown
    /// with what a page sent by itself named as such.
    #[test]
    fn the_tab_shows_the_switch_the_canary_and_a_pages_results() {
        let shared = Shared::in_memory();
        // A browser is opened while DOM Invader is off and the tab was never
        // looked at: no canary is made, and nothing is switched on.
        apply_prefs(&shared, false);
        assert_eq!(invader::settings(&shared), invader::Settings::default());
        let shown = texts(&shared).join("\n");
        let settings = invader::settings(&shared);
        assert!(!settings.on, "off by default");
        assert!(invader::valid_canary(&settings.canary), "a canary was made");
        for text in [
            "DOM Invader",
            "Canary",
            &settings.canary,
            "Off",
            "Nothing found yet",
        ] {
            assert!(shown.contains(text), "{text} is not in:\n{shown}");
        }

        let finding = |kind, name: &str, value: &str, stack: &str| Finding {
            kind,
            name: name.into(),
            value: value.into(),
            offset: 0,
            length: value.len(),
            frame_url: "http://shop.test/search?q=x".into(),
            stack: stack.into(),
            at_ms: 0,
        };
        let canary = settings.canary;
        let stack =
            "Error\n at set (webprobe-dom-invader.js:1:1)\n at show (http://shop.test/app.js:3:9)";
        let visit = Visit {
            id: 1,
            url: "http://shop.test/search?q=x".into(),
            findings: vec![
                finding(
                    Kind::Sink,
                    "element.innerHTML",
                    &format!("<b>{canary}</b>"),
                    stack,
                ),
                finding(Kind::Source, "location.search", &format!("?q={canary}"), ""),
            ],
            messages: vec![Message {
                key: 7,
                data: format!("{{\"cmd\":\"{canary}\"}}"),
                length: 20,
                kind: DataKind::Json,
                origin: "http://other.test".into(),
                source: "another window".into(),
                trusted: true,
                listeners: 1,
                read: Some(invader::Read {
                    data: true,
                    origin: false,
                    source: false,
                }),
                frame_url: "http://shop.test/search?q=x".into(),
                at_ms: 0,
            }],
            forged: 2,
            missed: true,
            ..Visit::default()
        };
        {
            let slot: ViewSlot = shared.tool_state.get_or_insert();
            let mut view = slot.lock();
            view.results.visits.push_back(visit);
            view.revision = Some(invader::revision(&shared));
        }
        let shown = texts(&shared).join("\n");
        for text in [
            "1 sink, 1 source",
            "sent results of its own",
            "not watched: reload it",
            "This page had loaded before it could be watched. Reload it to watch it.",
            "element.innerHTML",
            "Cross-site scripting",
            "location.search",
            "holds the canary",
            "called WebProbe's reporting function itself (2 times)",
            "show (http://shop.test/app.js:3:9)",
        ] {
            assert!(shown.contains(text), "{text} is not in:\n{shown}");
        }
        // The other tab of the page: its web messages.
        assert!(shown.contains("Sources and sinks (2)") && shown.contains("Messages (1)"));
        {
            let slot: ViewSlot = shared.tool_state.get_or_insert();
            slot.lock().messages = true;
        }
        let messages = texts(&shared).join("\n");
        for text in [
            "http://other.test",
            "another window",
            "data, and never the origin",
            "Send again",
            "Add the canary",
            "Data (JSON)",
        ] {
            assert!(messages.contains(text), "{text} is not in:\n{messages}");
        }
        assert!(
            !shown.contains("webprobe-dom-invader.js"),
            "the script's own frames are left out"
        );
    }

    #[test]
    fn the_canary_goes_into_every_text_of_a_message() {
        assert_eq!(with_canary("hello", DataKind::Text, "wp1"), "hellowp1");
        assert_eq!(with_canary("has wp1", DataKind::Text, "wp1"), "has wp1");
        let json = r#"{"type":"notice","n":3,"items":[{"text":"a"},"b wp1",null,true]}"#;
        assert_eq!(
            with_canary(json, DataKind::Json, "wp1"),
            r#"{"type":"noticewp1","n":3,"items":[{"text":"awp1"},"b wp1",null,true]}"#
        );
        // The text stays as it was written, and an escaped quote ends nothing.
        let spaced = "{ \"a\" : \"say \\\"hi\\\"\",\n  \"b\": [ \"\" ] }";
        assert_eq!(
            with_canary(spaced, DataKind::Json, "wp1"),
            "{ \"a\" : \"say \\\"hi\\\"wp1\",\n  \"b\": [ \"wp1\" ] }"
        );
        assert_eq!(
            with_canary("\"only\"", DataKind::Json, "wp1"),
            "\"onlywp1\""
        );
        assert_eq!(with_canary("{not json", DataKind::Json, "wp1"), "{not json");
        assert_eq!(with_canary("x", DataKind::Other, "wp1"), "x");
    }

    #[test]
    fn the_new_kinds_have_a_name_and_a_class() {
        let finding = |kind, value: &str| Finding {
            kind,
            name: "element.innerHTML".into(),
            value: value.into(),
            offset: 0,
            length: 0,
            frame_url: String::new(),
            stack: String::new(),
            at_ms: 0,
        };
        let gadget = finding(Kind::Gadget, "<b>canary-gadget-html-</b>");
        assert_eq!(
            class_of(&gadget, "canary"),
            "reached by the polluted property \"html\""
        );
        assert_eq!(kind_name(Kind::Clobber), "Clobbering");
        assert!(class_of(&finding(Kind::Clobber, "<a id=\"x\">"), "canary").contains("element"));
        assert_eq!(
            pollution_address("http://a.test/p?x=1#top", "wp1", true),
            "http://a.test/p?x=1&__proto__[wp1]=wp1#top"
        );
        assert_eq!(
            pollution_address("http://a.test/p#top", "wp1", false),
            "http://a.test/p#__proto__[wp1]=wp1"
        );
        assert_eq!(
            pollution_address("http://a.test/p", "wp1", true),
            "http://a.test/p?__proto__[wp1]=wp1"
        );
    }

    /// "Send to" takes the browser's own request for the document when the
    /// history has it, the newest one, and a plain GET when it has not.
    #[test]
    fn send_to_takes_the_browsers_own_request_from_the_history() {
        let shared = Shared::in_memory();
        let item = |id: u64, path: &str, cookie: &str| {
            let request =
                format!("POST {path} HTTP/1.1\r\nHost: shop.test\r\nCookie: {cookie}\r\n\r\n");
            HistEntry {
                id,
                method: "POST".into(),
                host: "shop.test".into(),
                port: 443,
                https: true,
                path: path.into(),
                req_raw: request.into(),
                ..HistEntry::default()
            }
        };
        for entry in [
            item(1, "/search?q=x", "sid=old"),
            item(2, "/other", "sid=other"),
            item(3, "/search?q=x", "sid=new"),
            item(4, "/search?q=y", "sid=y"),
        ] {
            shared.history.push(entry);
        }
        let plain = request_for("https://SHOP.test/search?q=x#frag").unwrap();
        let found = browsers_request(&shared, &plain).unwrap();
        assert_eq!(found.id, 3);
        assert!(String::from_utf8_lossy(&found.req_raw).contains("sid=new"));
        // Another port or scheme is another document.
        let other = request_for("http://shop.test/search?q=x").unwrap();
        assert!(browsers_request(&shared, &other).is_none());
        let none = request_for("https://shop.test/never").unwrap();
        assert!(browsers_request(&shared, &none).is_none());
    }

    #[test]
    fn an_address_becomes_a_get_request() {
        let entry = request_for("https://shop.test:8443/a/b?x=canary#frag").unwrap();
        assert_eq!(
            (entry.host.as_str(), entry.port, entry.https),
            ("shop.test", 8443, true)
        );
        assert_eq!(entry.path, "/a/b?x=canary");
        let raw = String::from_utf8_lossy(&entry.req_raw).into_owned();
        assert_eq!(
            raw,
            "GET /a/b?x=canary HTTP/1.1\r\nHost: shop.test:8443\r\n\r\n"
        );
        let plain = request_for("http://shop.test").unwrap();
        assert_eq!(
            (plain.port, plain.https, plain.path.as_str()),
            (80, false, "/")
        );
        let query = request_for("http://shop.test?x=1").unwrap();
        assert_eq!(query.path, "/?x=1");
        let v6 = request_for("http://[::1]:8080/").unwrap();
        assert_eq!((v6.host.as_str(), v6.port), ("::1", 8080));
        assert_eq!(request_for("http://[::1]/").unwrap().port, 80);
        for bad in [
            "about:blank",
            "ftp://a.test/",
            "http:///x",
            "http://a.test/a b",
            "javascript:1",
        ] {
            assert!(request_for(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_long_value_is_shown_around_the_canary() {
        let value = format!("{}canary77{}", "a".repeat(200), "b\n".repeat(100));
        let short = one_line(&value, "canary77", 60);
        assert!(short.starts_with('…') && short.ends_with('…'));
        assert!(short.contains("canary77") && !short.contains('\n'));
        assert_eq!(short.chars().count(), 62);
        assert_eq!(one_line("x canary77", "canary77", 60), "x canary77");
        let job = marked("a canary77 b canary77", "canary77", 12.0);
        assert_eq!(job.sections.len(), 5);
    }
}
