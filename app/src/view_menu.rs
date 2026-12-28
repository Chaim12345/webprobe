//! The right-click menu of the Request and Response views that only show a
//! message: Proxy history, the site map, Logger, Organizer, Search, the
//! issues, attack results, and Repeater's response. What is picked is done by
//! `ui::view_commands` in the same frame's end.

use crate::msgpane::{PaneState, message_pane_ex};
use crate::{App, net};
use eframe::egui::{self, RichText, Ui};
use std::cell::RefCell;
use std::sync::Arc;
use webprobe_core::ext_host::{MenuContext, MenuMessage};

/// Label and command; an empty label is a separator.
const SEND_TO: &[(&str, &str)] = &[
    ("Active scan selected message", "scan"),
    ("Passive scan selected message", "passive"),
    ("", ""),
    ("Send to Intruder", "intruder"),
    ("Send to Repeater", "repeater"),
    ("Send to Sequencer", "sequencer"),
    ("Send to Comparer", "comparer"),
    ("Send to Decoder", "decoder"),
    ("Send to Organizer", "organizer"),
];

const IN_BROWSER: &[(&str, &str)] = &[
    ("In original session", "/repeat/tool/{}?session=original"),
    ("In current session", "/repeat/tool/{}"),
];

const ENGAGEMENT: &[(&str, &str)] = &[
    ("Find references", "find_refs"),
    ("Generate CSRF PoC", "csrf_poc"),
    ("Guess parameters", "guess_params"),
];

const COPY: &[(&str, &str)] = &[
    ("Copy URL", "copy_url"),
    ("Copy as curl command (bash)", "copy_curl"),
    ("Copy to file", "copy_file"),
    ("Save item", "save_item"),
];

/// What was picked, and on what.
pub struct Picked {
    pub cmd: &'static str,
    /// In the Response view.
    pub response: bool,
    pub selection: Option<String>,
}

/// A pick with the exchange it is for.
pub struct Asked {
    pub picked: Picked,
    pub entry: net::HistEntry,
    pub tool: &'static str,
}

/// A row of the menu; true when it was picked.
fn menu_action(ui: &mut Ui, label: &str) -> bool {
    let text = RichText::new(label).size(13.0);
    let row = egui::Button::new(text).wrap_mode(egui::TextWrapMode::Extend);
    let picked = ui.add(row).clicked();
    if picked {
        ui.close();
    }
    picked
}

/// The commands of a row that stands for one exchange, the same as in its
/// views; what was picked goes to [`ask`].
pub fn row_items(ui: &mut Ui, has_response: bool) -> Option<&'static str> {
    let mut picked = None;
    for (label, cmd) in SEND_TO {
        if label.is_empty() {
            ui.separator();
        } else if *cmd == "comparer" {
            if menu_action(ui, "Send to Comparer (request)") {
                picked = Some("cmp_req");
            }
            if has_response && menu_action(ui, "Send to Comparer (response)") {
                picked = Some("cmp_resp");
            }
        } else if menu_action(ui, label) {
            picked = Some(cmd);
        }
    }
    ui.separator();
    for (label, cmd) in COPY {
        // The row has the message, no part of it.
        if *cmd != "copy_file" && menu_action(ui, label) {
            picked = Some(cmd);
        }
    }
    picked
}

/// Have `cmd` done on `entry` in this frame's end.
pub fn ask(
    app: &mut App,
    ctx: &egui::Context,
    entry: net::HistEntry,
    tool: &'static str,
    cmd: &'static str,
) {
    app.detail.asked = Some(Asked {
        picked: Picked {
            cmd,
            response: false,
            selection: None,
        },
        entry,
        tool,
    });
    ctx.request_repaint();
}

/// The menu of one exchange's two views. Draw them with [`pane`],
/// then call [`ViewMenu::finish`].
pub struct ViewMenu<'a> {
    shared: Arc<net::Shared>,
    tool: &'static str,
    /// The list the exchange is a row of, for what an extension notes on it:
    /// the crawler's items or the Proxy history.
    crawled: Option<bool>,
    entry: Box<dyn Fn() -> net::HistEntry + 'a>,
    picked: RefCell<Option<Picked>>,
}

impl<'a> ViewMenu<'a> {
    /// `entry` gives the exchange shown; it is asked when the menu needs it.
    pub fn new(
        app: &App,
        tool: &'static str,
        entry: impl Fn() -> net::HistEntry + 'a,
    ) -> ViewMenu<'a> {
        ViewMenu {
            shared: app.shared.clone(),
            tool,
            crawled: None,
            entry: Box::new(entry),
            picked: RefCell::default(),
        }
    }

    /// The exchange is a row of the Proxy history, or of the crawler's items.
    pub fn row_of(mut self, crawled: bool) -> Self {
        self.crawled = Some(crawled);
        self
    }

    fn items(&self, ui: &mut Ui, response: bool, has_response: bool, selection: Option<String>) {
        ui.set_min_width(240.0);
        ui.spacing_mut().item_spacing.y = 0.0;
        ui.spacing_mut().button_padding.y = 4.0;
        let mut cmd = None;
        let list = |ui: &mut Ui, items: &[(&str, &'static str)], cmd: &mut Option<_>| {
            for (label, c) in items {
                if label.is_empty() {
                    ui.separator();
                } else if menu_action(ui, label) {
                    *cmd = Some(*c);
                }
            }
        };
        let sub = |ui: &mut Ui, title: &str, items: &[(&str, &'static str)], cmd: &mut _| {
            ui.menu_button(RichText::new(title).size(13.0), |ui| list(ui, items, cmd));
        };
        list(ui, SEND_TO, &mut cmd);
        match crate::manual_issue_ui::record_menu(ui, true, has_response) {
            Some(crate::manual_issue_ui::Pick::Create) => cmd = Some("issue_create"),
            Some(crate::manual_issue_ui::Pick::AddTo) => cmd = Some("issue_add"),
            None => {}
        }
        if has_response && menu_action(ui, "Open response in browser") {
            cmd = Some("/show/tool/{}");
        }
        sub(ui, "Request in browser", IN_BROWSER, &mut cmd);
        sub(ui, "Engagement tools", ENGAGEMENT, &mut cmd);
        ui.separator();
        list(ui, COPY, &mut cmd);
        if response && menu_action(ui, "Copy links in response") {
            cmd = Some("copy_links");
        }
        if crate::ext_menu::adds_items(&self.shared) {
            let context = self.context(response, selection.as_deref());
            crate::ext_menu::submenu(ui, &self.shared, &context, None);
        }
        if let Some(cmd) = cmd {
            *self.picked.borrow_mut() = Some(Picked {
                cmd,
                response,
                selection,
            });
        }
    }

    /// What the extensions get for their items (Montoya's MESSAGE_VIEWER
    /// menus, with the selection at its first occurrence in the message).
    fn context(&self, response: bool, selection: Option<&str>) -> MenuContext {
        let e = (self.entry)();
        let side = if response { "RESPONSE" } else { "REQUEST" };
        let raw = side_of(&e, response);
        let at = selection
            .filter(|s| !s.is_empty())
            .and_then(|s| crate::util::find_sub(raw, s.as_bytes()).map(|a| (a, a + s.len())))
            .unwrap_or_default();
        let mut message = crate::ext_menu::message_of(&self.shared, &e, self.crawled == Some(true));
        if self.crawled.is_none() {
            message = MenuMessage {
                request: message.request,
                response: message.response,
                service: message.service,
                ..Default::default()
            };
        }
        MenuContext {
            tool: self.tool.into(),
            invocation: format!("MESSAGE_VIEWER_{side}"),
            messages: vec![message],
            editor: Some((side.into(), at.0, at.1, at.0)),
            ..Default::default()
        }
    }

    /// Hand on what was picked in this frame.
    pub fn finish(self, app: &mut App, ctx: &egui::Context) {
        if let Some(picked) = self.picked.into_inner() {
            app.detail.asked = Some(Asked {
                picked,
                entry: (self.entry)(),
                tool: self.tool,
            });
            ctx.request_repaint();
        }
    }
}

/// A Request or Response view with `menu` on it.
#[expect(clippy::too_many_arguments, reason = "message_pane's arguments")]
pub fn pane(
    menu: Option<&ViewMenu>,
    ui: &mut Ui,
    id: &str,
    bytes: Option<&[u8]>,
    st: &mut PaneState,
    response: bool,
    height: f32,
    has_response: bool,
) {
    let title = if response { "Response" } else { "Request" };
    let mut items = |ui: &mut Ui, selection| {
        if let Some(menu) = menu {
            menu.items(ui, response, has_response, selection);
        }
    };
    let offered = menu.is_some() && bytes.is_some();
    let items = offered.then_some(&mut items as crate::msgpane::PaneMenu);
    message_pane_ex(ui, id, title, bytes, st, response, height, items);
}

/// An exchange known by its bytes and where it went.
pub fn exchange(
    host: &str,
    port: u16,
    https: bool,
    request: &[u8],
    response: Option<&[u8]>,
) -> net::HistEntry {
    let first = |raw: &[u8]| {
        let line = raw.split(|b| *b == b'\n').next().unwrap_or_default();
        String::from_utf8_lossy(line).trim_end().to_string()
    };
    let line = first(request);
    let mut words = line.split(' ');
    net::HistEntry {
        method: words.next().unwrap_or_default().to_string(),
        path: words.next().unwrap_or_default().to_string(),
        host: host.to_string(),
        port,
        https,
        status: response
            .map(first)
            .and_then(|l| l.split(' ').nth(1).map(str::to_string))
            .unwrap_or_default(),
        resp_len: response.map_or(0, <[u8]>::len),
        req_raw: request.to_vec().into(),
        resp_raw: response.map(|r| r.to_vec().into()),
        ts: crate::util::now_secs(),
        ..Default::default()
    }
}

pub fn side_of(e: &net::HistEntry, response: bool) -> &[u8] {
    if response {
        e.resp_raw.as_deref().unwrap_or_default()
    } else {
        &e.req_raw
    }
}
