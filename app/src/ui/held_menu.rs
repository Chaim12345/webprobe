//! The menu of a message held in Proxy > Intercept: on its row and in its
//! editor. What it sends to another tool is the message as it is edited now;
//! the message itself stays held.

use super::entry_command;
use crate::feedback::{Level, toast};
use crate::repeater_ops::{
    self as rep, BodyEncoding, COLLABORATOR_OFF, MenuEntry, Needs, RepAction, Service,
};
use crate::{App, net, util};
use MenuEntry::{Item, Separator, Sub};
use eframe::egui::{self, Ui};
use webprobe_core::ext_host::{HttpService, MenuContext, MenuMessage};
use webprobe_core::net::{InterceptKind, LeaveOut};
use webprobe_core::upstream::UpstreamKind;

/// A held request's entries that Repeater's request menu has too, in the same
/// order.
const REQUEST: &[MenuEntry] = &[
    Item(
        "Active scan selected message",
        RepAction::ActiveScan,
        Needs::Nothing,
    ),
    Separator,
    Item(
        "Send to Intruder\tCtrl+I",
        RepAction::ToIntruder,
        Needs::Nothing,
    ),
    Item(
        "Send to Repeater\tCtrl+R",
        RepAction::ToRepeater,
        Needs::Nothing,
    ),
    Item("Send to Sequencer", RepAction::ToSequencer, Needs::Nothing),
    Item(
        "Send to Comparer",
        RepAction::ToComparerRequest,
        Needs::Nothing,
    ),
    Item("Send to Decoder", RepAction::ToDecoder, Needs::Nothing),
    Item(
        "Send to Organizer\tCtrl+O",
        RepAction::ToOrganizer,
        Needs::Nothing,
    ),
    Item(
        "Insert Collaborator payload",
        RepAction::InsertCollaboratorPayload,
        Needs::Collaborator,
    ),
    Separator,
    Item(
        "Change request method",
        RepAction::ChangeMethod,
        Needs::Nothing,
    ),
    Sub("Change body encoding", rep::ENCODING_MENU),
    Sub("Convert body", rep::CONVERT_BODY_MENU),
    Item("Copy URL", RepAction::CopyUrl, Needs::Nothing),
    Item(
        "Copy as curl command (bash)",
        RepAction::CopyCurl,
        Needs::Nothing,
    ),
    Separator,
];

/// What a held response or WebSocket message offers.
const OTHER: &[MenuEntry] = &[
    Item(
        "Send to Comparer",
        RepAction::ToComparerRequest,
        Needs::Nothing,
    ),
    Item("Send to Decoder", RepAction::ToDecoder, Needs::Nothing),
    Separator,
];

const SELECTION: &[MenuEntry] = &[
    Item("Copy\tCtrl+C", RepAction::CopySelection, Needs::Selection),
    Sub("Convert selection", rep::CONVERT_MENU),
];

/// A choice from the menu.
#[derive(Clone, Copy, Debug)]
pub enum Pick {
    /// One that Repeater has as well.
    Rep(RepAction),
    /// "Do intercept > Response to this request", on or off.
    HoldResponse(bool),
    /// "Don't intercept requests" and "Don't intercept responses".
    LeaveOut(LeaveOut),
}

/// What the menu shows of the selected message, read before it is drawn.
pub struct Held {
    pub id: u64,
    pub kind: InterceptKind,
    service: HttpService,
    /// The file extension of the request's path, empty for none.
    extension: String,
    /// Where the request goes, when that is known already.
    ip: Option<std::net::IpAddr>,
    /// Of a held response; empty for none.
    status: String,
    content_type: String,
    hold_response: bool,
    collaborator: bool,
}

/// The target editor name of the message, for what an extension makes of it.
fn target(id: u64) -> String {
    format!("InterceptMenu:{id}")
}

impl Held {
    pub fn of(app: &App, id: u64) -> Option<Held> {
        let queue = app.shared.intercept.queue.lock();
        let item = queue.iter().find(|i| i.id == id)?;
        let https = match item.kind {
            InterceptKind::Request { https } | InterceptKind::Response { https } => https,
            InterceptKind::WebSocket { .. } => false,
        };
        // The path of the text on screen: the user may have changed it.
        let words = app.icpt.text.lines().next().unwrap_or_default();
        let path = words.split(' ').nth(1).unwrap_or_default();
        let response = matches!(item.kind, InterceptKind::Response { .. });
        let head = &item.bytes[..item.bytes.len().min(MAX_HEAD)];
        let parts = response.then(|| util::parse_http(head));
        let status = |p: &util::HttpParts| {
            let code = p.status.split_whitespace().next();
            code.unwrap_or_default().to_string()
        };
        let content_type = |p: &util::HttpParts| {
            let header = util::get_header(&p.headers, "Content-Type")?;
            Some(header.split(';').next()?.trim().to_string())
        };
        // An upstream proxy looks the name up itself.
        let direct = app.shared.upstream_for(&item.host).kind == UpstreamKind::None;
        Some(Held {
            id,
            kind: item.kind,
            service: HttpService::new(&item.host, item.port, https),
            extension: webprobe_core::intercept_rules::extension_of(path),
            ip: direct
                .then(|| net::resolve_ip(&app.shared, &item.host).parse().ok())
                .flatten(),
            status: parts.as_ref().map(status).unwrap_or_default(),
            content_type: parts.as_ref().and_then(content_type).unwrap_or_default(),
            hold_response: item.hold_response.load(std::sync::atomic::Ordering::SeqCst),
            collaborator: !webprobe_core::tool_settings::get(&app.shared).collaborator_off,
        })
    }

    fn is_request(&self) -> bool {
        matches!(self.kind, InterceptKind::Request { .. })
    }

    fn is_response(&self) -> bool {
        matches!(self.kind, InterceptKind::Response { .. })
    }

    /// Draw the menu. `selection`: in the editor, whether text is selected;
    /// None on the row. `bytes` gives the message to the extensions' items.
    pub fn menu(
        &self,
        ui: &mut Ui,
        shared: &std::sync::Arc<net::Shared>,
        selection: Option<bool>,
        bytes: impl FnOnce() -> Vec<u8>,
    ) -> Option<Pick> {
        ui.set_min_width(240.0);
        ui.spacing_mut().item_spacing.y = 0.0;
        ui.spacing_mut().button_padding.y = 4.0;
        let entries = if self.is_request() { REQUEST } else { OTHER };
        let selected = selection.unwrap_or_default();
        let rows = |ui: &mut Ui, entries| {
            rep::menu_rows(ui, &mut false, entries, selected, false, self.collaborator)
                .map(Pick::Rep)
        };
        let mut pick = rows(ui, entries);
        if self.is_request() {
            pick = self.interception(ui).or(pick);
        } else if self.is_response() {
            pick = self.responses(ui).or(pick);
        }
        if selection.is_some() {
            if self.is_request() || self.is_response() {
                ui.separator();
            }
            pick = rows(ui, SELECTION).or(pick);
        }
        if self.is_request() {
            let context = MenuContext {
                tool: "Proxy".into(),
                invocation: "PROXY_INTERCEPT".into(),
                messages: vec![MenuMessage {
                    request: bytes(),
                    service: self.service.clone(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            crate::ext_menu::submenu(ui, shared, &context, Some(&target(self.id)));
        }
        pick
    }

    /// Burp's "Don't intercept requests" and "Do intercept".
    fn interception(&self, ui: &mut Ui) -> Option<Pick> {
        let mut pick = None;
        ui.menu_button("Don't intercept requests", |ui| {
            let mut offer = |ui: &mut Ui, label: String, what| {
                if ui.button(label).clicked() {
                    pick = Some(Pick::LeaveOut(what));
                    ui.close();
                }
            };
            offer(
                ui,
                format!("To this host ({})", self.service.host),
                LeaveOut::Host,
            );
            if let Some(ip) = self.ip {
                offer(
                    ui,
                    format!("To this IP address ({ip})"),
                    LeaveOut::IpAddress(ip),
                );
            }
            if !self.extension.is_empty() {
                offer(
                    ui,
                    format!("With this file extension ({})", self.extension),
                    LeaveOut::FileExtension,
                );
            }
            offer(ui, "To this directory".into(), LeaveOut::Directory);
        });
        ui.menu_button("Do intercept", |ui| {
            let mut on = self.hold_response;
            if ui.checkbox(&mut on, "Response to this request").changed() {
                pick = Some(Pick::HoldResponse(on));
                ui.close();
            }
        });
        pick
    }
}

impl Held {
    /// Burp's "Don't intercept responses".
    fn responses(&self, ui: &mut Ui) -> Option<Pick> {
        let host = format!("From this host ({})", self.service.host);
        let mut entries = vec![(host, LeaveOut::Host)];
        if let Some(ip) = self.ip {
            let label = format!("From this IP address ({ip})");
            entries.push((label, LeaveOut::IpAddress(ip)));
        }
        if !self.status.is_empty() {
            let label = format!("With this response code ({})", self.status);
            entries.push((label, LeaveOut::StatusCode));
        }
        if !self.content_type.is_empty() {
            let label = format!("With this content type ({})", self.content_type);
            entries.push((label, LeaveOut::ContentType));
        }
        let mut pick = None;
        ui.menu_button("Don't intercept responses", |ui| {
            for (label, what) in entries {
                if ui.button(label).clicked() {
                    pick = Some(Pick::LeaveOut(what));
                    ui.close();
                }
            }
        });
        pick
    }
}

/// How much of a held response is read for its status and content type.
const MAX_HEAD: usize = 64 * 1024;

/// The selected held request with its edits, as an item other tools take.
/// None when a response, a WebSocket message or nothing is held.
pub fn entry(app: &App) -> Option<net::HistEntry> {
    let id = app.icpt.cur?;
    let (host, port, https) = {
        let queue = app.shared.intercept.queue.lock();
        let item = queue.iter().find(|i| i.id == id)?;
        let InterceptKind::Request { https } = item.kind else {
            return None;
        };
        (item.host.clone(), item.port, https)
    };
    let raw = app.icpt.bytes();
    let parts = util::parse_http(&raw);
    Some(net::HistEntry {
        method: parts.method.clone(),
        path: rep::request_path(&parts.path).to_string(),
        host,
        port,
        https,
        req_raw: raw.into(),
        ts: util::now_secs(),
        ..Default::default()
    })
}

/// Whether the hotkeys of the "Send to" commands mean the held message: the
/// Intercept tab is on screen and holds one.
pub fn on_screen(app: &App) -> bool {
    app.tab == crate::nav::Tab::Proxy && app.hist.proxy_sub == 0 && app.icpt.cur.is_some()
}

/// Send the held request to the tool of `cmd` ("repeater", "intruder", ...).
pub fn send_to(app: &mut App, cmd: &str) {
    match entry(app) {
        Some(e) => {
            entry_command(app, &e, cmd, "Proxy");
            if cmd == "intruder" {
                toast(Level::Success, "Sent to Intruder");
            }
        }
        None => toast(Level::Warn, "Select a held request first"),
    }
}

/// Change the text on screen, keeping the bytes behind it in step.
fn edit(app: &mut App, change: impl FnOnce(&str) -> String) {
    app.icpt.text = change(&app.icpt.text);
    app.icpt.set_bytes(app.icpt.bytes());
}

/// Run what was picked from the menu of the held message `id`.
pub fn run(app: &mut App, ctx: &egui::Context, id: u64, pick: Pick) {
    match pick {
        Pick::HoldResponse(on) => {
            net::hold_response_to(&app.shared, id, on);
        }
        Pick::LeaveOut(what) => leave_out(app, id, what),
        Pick::Rep(action) => run_shared(app, ctx, action),
    }
}

fn leave_out(app: &mut App, id: u64, what: LeaveOut) {
    let Some(held) = Held::of(app, id) else {
        return;
    };
    let Some(rule) = net::leave_out_rule(&held.service, &app.icpt.bytes(), what) else {
        return;
    };
    let of = if held.is_response() {
        "a response"
    } else {
        "a request"
    };
    let text = format!(
        "Added {of} interception rule: {} {} {}. Change it in Proxy settings.",
        rule.kind.match_type(),
        rule.kind.relationship(true).to_lowercase(),
        rule.condition
    );
    if held.is_response() {
        let mut rules = app.shared.intercept.response_rules.lock();
        if !rules.rules().rules.contains(&rule) {
            rules.update(|table| table.rules.push(rule));
        }
    } else {
        let mut rules = app.shared.intercept.rules.lock();
        if !rules.contains(&rule) {
            rules.push(rule);
        }
    }
    toast(Level::Success, text);
}

fn run_shared(app: &mut App, ctx: &egui::Context, action: RepAction) {
    let sel = app.icpt.pane.sel;
    match action {
        RepAction::ActiveScan => send_to(app, "scan"),
        RepAction::ToIntruder => send_to(app, "intruder"),
        RepAction::ToRepeater => send_to(app, "repeater"),
        RepAction::ToSequencer => send_to(app, "sequencer"),
        RepAction::ToOrganizer => send_to(app, "organizer"),
        RepAction::ToComparerRequest => {
            let selected = rep::selected_text(&app.icpt.text, sel);
            let bytes = (selected.as_ref()).map_or_else(|| app.icpt.bytes(), |s| s.clone().into());
            match entry(app).filter(|_| selected.is_none()) {
                Some(e) => {
                    let sent = crate::sent::Sent::of(&e);
                    app.comparer.push_sent(&bytes, sent);
                }
                None => app.comparer.push_bytes(&bytes),
            }
            toast(Level::Success, "Sent to Comparer");
        }
        RepAction::ToDecoder => {
            let selected = rep::selected_text(&app.icpt.text, sel);
            app.decoder.input = selected.map_or_else(|| app.icpt.bytes(), String::into_bytes);
            app.sent_to_tool(crate::nav::Tab::Decoder);
        }
        RepAction::InsertCollaboratorPayload => {
            if webprobe_core::tool_settings::get(&app.shared).collaborator_off {
                return toast(Level::Warn, COLLABORATOR_OFF);
            }
            let payload = app.collab_state.lock().generate_payload().dns_name;
            let (_, after) = rep::insert_at(&app.icpt.text, sel, &payload);
            edit(app, |text| rep::insert_at(text, sel, &payload).0);
            app.icpt.pane.sel = Some(after);
        }
        RepAction::ChangeMethod => edit(app, rep::toggle_request_method),
        RepAction::BodyEncoding(to) => change_encoding(app, to),
        RepAction::ConvertBody(to) => {
            let binary = util::binary_body_of_raw(&app.icpt.bytes()).is_some();
            if crate::convert_body_ui::convert(&mut app.icpt.text, to, binary) {
                app.icpt.set_bytes(app.icpt.bytes());
            }
        }
        RepAction::CopyUrl | RepAction::CopyCurl => {
            let Some(e) = entry(app) else { return };
            let service = Service::new(&e.host, e.port, e.https);
            let url = rep::request_url(&app.icpt.text, &service);
            ctx.copy_text(match action {
                RepAction::CopyUrl => url,
                _ => rep::curl_command(&e.req_raw, &url),
            });
        }
        RepAction::CopySelection => {
            if let Some(text) = rep::selected_text(&app.icpt.text, sel) {
                ctx.copy_text(text);
            }
        }
        RepAction::ConvertSelection(transform) => {
            let mut text = app.icpt.text.clone();
            let done =
                sel.and_then(|s| crate::msgpane::transform_selection(&mut text, s, transform));
            match done {
                Some(after) => {
                    edit(app, |_| text);
                    app.icpt.pane.sel = Some(after);
                }
                None => toast(Level::Warn, "Select text that can be converted first"),
            }
        }
        // The menu has no other.
        _ => {}
    }
}

fn change_encoding(app: &mut App, to: BodyEncoding) {
    let binary = util::binary_body_of_raw(&app.icpt.bytes()).is_some();
    let changed = rep::convert_body_encoding(&app.icpt.text, to, &rep::form_boundary());
    match changed.filter(|_| !binary) {
        Some(text) => edit(app, |_| text),
        None => toast(
            Level::Info,
            "The request has no text body of parameters to convert",
        ),
    }
}

/// Take the request an extension's menu item made of the held message `id`.
pub fn take_extension_edit(app: &mut App, id: u64) {
    if let Some(raw) = crate::ext_menu::take_edit(&target(id)) {
        app.icpt.set_bytes(raw);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nav::Tab;

    const REQUEST: &str = "POST /app/a.php?q=1 HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\nx=1";

    /// An app whose Intercept tab shows `message`, held as `kind`.
    fn holding(message: &[u8], kind: InterceptKind) -> (App, egui::Context) {
        let mut app = App::new(net::Shared::in_memory());
        let (tx, _) = std::sync::mpsc::channel();
        let item = net::InterceptItem::new(7, "h.test", 8080, message, tx, kind);
        app.shared.intercept.queue.lock().push(item);
        app.tab = Tab::Proxy;
        app.hist.proxy_sub = 0;
        let ctx = egui::Context::default();
        draw(&mut app, &ctx, vec![]);
        assert_eq!(app.icpt.cur, Some(7));
        (app, ctx)
    }

    /// One frame of the tab: every text painted, with where it is.
    fn draw(
        app: &mut App,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> Vec<(String, egui::Pos2)> {
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 1000.0));
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            events,
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| {
            egui::CentralPanel::default().show(ui, |ui| crate::ui::proxy_intercept(app, ui));
        });
        let texts = (out.shapes.iter())
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => {
                    let at = t.pos + t.galley.rect.center().to_vec2();
                    Some((t.galley.job.text.clone(), at))
                }
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        texts
    }

    fn request() -> (App, egui::Context) {
        holding(REQUEST.as_bytes(), InterceptKind::Request { https: false })
    }

    fn pick(app: &mut App, ctx: &egui::Context, action: RepAction) {
        run(app, ctx, 7, Pick::Rep(action));
    }

    /// The texts drawn after a right click on the drawn text `on`.
    fn menu_on(app: &mut App, ctx: &egui::Context, on: &str) -> Vec<String> {
        for _ in 0..2 {
            draw(app, ctx, vec![]);
        }
        let texts = draw(app, ctx, vec![]);
        let at = (texts.iter().find(|(t, _)| t.contains(on)))
            .unwrap_or_else(|| panic!("{on} is not drawn: {texts:?}"))
            .1;
        draw(app, ctx, vec![egui::Event::PointerMoved(at)]);
        for pressed in [true, false] {
            let button = egui::Event::PointerButton {
                pos: at,
                button: egui::PointerButton::Secondary,
                pressed,
                modifiers: Default::default(),
            };
            draw(app, ctx, vec![button]);
        }
        draw(app, ctx, vec![]);
        let texts = draw(app, ctx, vec![]);
        texts.into_iter().map(|(t, _)| t).collect()
    }

    #[test]
    fn a_right_click_on_a_held_request_offers_the_tools_in_the_row_and_the_editor() {
        for on in ["http://h.test:8080/app/a.php", "HTTP/1.1"] {
            let (mut app, ctx) = request();
            let texts = menu_on(&mut app, &ctx, on);
            let has = |label: &str| texts.iter().any(|t| t.starts_with(label));
            for label in [
                "Send to Repeater",
                "Send to Intruder",
                "Send to Organizer",
                "Change request method",
                "Copy URL",
                "Don't intercept requests",
                "Do intercept",
            ] {
                assert!(has(label), "{label} after a click on {on}: {texts:?}");
            }
            let editor = on == "HTTP/1.1";
            assert_eq!(has("Convert selection"), editor);
            assert_eq!(has("Copy row"), !editor);
        }
    }

    #[test]
    fn a_held_response_offers_what_a_response_can_be_sent_to() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let (mut app, ctx) = holding(response, InterceptKind::Response { https: false });
        let texts = menu_on(&mut app, &ctx, "HTTP/1.1");
        let has = |label: &str| texts.iter().any(|t| t.starts_with(label));
        assert!(
            has("Send to Decoder") && has("Send to Comparer"),
            "{texts:?}"
        );
        assert!(
            !has("Send to Repeater") && !has("Do intercept"),
            "{texts:?}"
        );
        pick(&mut app, &ctx, RepAction::ToDecoder);
        assert_eq!(app.decoder.input, response);
    }

    #[test]
    fn a_held_request_goes_to_the_other_tools_as_it_is_edited_and_stays_held() {
        let (mut app, ctx) = request();
        app.icpt.text = app.icpt.text.replace("/app/a.php", "/edited");
        let before = app.shared.repeaters.lock().len();
        let hotkey = |id| crate::shortcuts::index_of(id).unwrap();
        crate::ui::run_shortcut(&mut app, hotkey("send_to_repeater"));
        let tabs = app.shared.repeaters.lock();
        assert_eq!(tabs.len(), before + 1);
        let tab = tabs.last().unwrap();
        assert!(
            tab.request.starts_with("POST /edited?q=1 "),
            "{}",
            tab.request
        );
        assert_eq!(
            (tab.host.as_str(), tab.port, tab.https),
            ("h.test", 8080, false)
        );
        drop(tabs);
        app.tab = Tab::Proxy;
        crate::ui::run_shortcut(&mut app, hotkey("send_to_organizer"));
        let organizer = app.shared.organizer();
        assert!(
            organizer.lock().list()[0]
                .request
                .starts_with("POST /edited?q=1 ")
        );
        pick(&mut app, &ctx, RepAction::ToSequencer);
        assert_eq!(app.sequencer.requests[0].path, "/edited?q=1");
        pick(&mut app, &ctx, RepAction::ToComparerRequest);
        assert!(app.comparer.items[0].starts_with("POST /edited?q=1 "));
        assert_eq!(app.shared.intercept.queue.lock().len(), 1);
    }

    #[test]
    fn the_menus_edits_reach_the_message_that_is_forwarded() {
        let (mut app, ctx) = request();
        let head = "POST /app/a.php".chars().count();
        app.icpt.pane.sel = Some((head - 5, head));
        pick(&mut app, &ctx, RepAction::InsertCollaboratorPayload);
        let first = |app: &App| {
            let bytes = String::from_utf8(app.icpt.bytes()).unwrap();
            bytes.lines().next().unwrap().to_string()
        };
        let line = first(&app);
        assert!(!line.contains("a.php") && line.len() > 40, "{line}");
        pick(&mut app, &ctx, RepAction::ChangeMethod);
        assert!(first(&app).starts_with("GET /app/"), "{}", first(&app));
        assert!(first(&app).contains("x=1"), "{}", first(&app));
        pick(&mut app, &ctx, RepAction::ChangeMethod);
        let multipart = RepAction::BodyEncoding(BodyEncoding::Multipart);
        pick(&mut app, &ctx, multipart);
        let sent = String::from_utf8(app.icpt.bytes()).unwrap();
        assert!(
            sent.contains("multipart/form-data; boundary=----WebKit"),
            "{sent}"
        );
    }

    #[test]
    fn interception_choices_are_kept_with_the_request_and_in_the_rules() {
        let (mut app, ctx) = request();
        run(&mut app, &ctx, 7, Pick::HoldResponse(true));
        assert!(Held::of(&app, 7).unwrap().hold_response);
        let rules = app.shared.intercept.rules.lock().len();
        for _ in 0..2 {
            run(&mut app, &ctx, 7, Pick::LeaveOut(LeaveOut::FileExtension));
        }
        let now = app.shared.intercept.rules.lock().rules().to_vec();
        assert_eq!(now.len(), rules + 1, "added once");
        assert_eq!(now.last().unwrap().condition, "^php$");
    }

    /// #2364: the entries of a held response, and the rule each adds.
    #[test]
    fn a_held_response_offers_to_leave_out_others_like_it() {
        let message = b"HTTP/1.1 302 Found\r\nContent-Type: text/html; charset=utf-8\r\n\r\nx";
        let (mut app, ctx) = holding(message, InterceptKind::Response { https: false });
        let held = Held::of(&app, 7).unwrap();
        assert_eq!((&*held.status, &*held.content_type), ("302", "text/html"));
        let before = app.shared.intercept.response_rules.lock().rules().rules;
        for what in [LeaveOut::StatusCode, LeaveOut::StatusCode, LeaveOut::Host] {
            run(&mut app, &ctx, 7, Pick::LeaveOut(what));
        }
        let now = app.shared.intercept.response_rules.lock().rules().rules;
        let added: Vec<&str> = (now[before.len()..].iter())
            .map(|rule| rule.condition.as_str())
            .collect();
        assert_eq!(added, ["^302$", "^h\\.test$"]);
    }
}
