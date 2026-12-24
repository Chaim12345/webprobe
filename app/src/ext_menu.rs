//! "Extensions" in WebProbe's context menus: the items Montoya extensions
//! add (`registerContextMenuItemsProvider`), asked for once when the menu
//! opens and run in the extension's JVM when chosen. Also the "Extension
//! editors" hand-off of a message to extension-provided editors.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use webprobe_core::sync::Mutex;

use eframe::egui;
use webprobe_core::ext_host::{MenuContext, MenuItem, MenuMessage, MenuOutcome, ProxyHooks};
use webprobe_core::net::{HistEntry, HistRow, Shared};

/// The items of one opened menu: asked for on a worker thread (a call into
/// the extension's JVM), `None` until they arrive.
type Found = Vec<(Arc<dyn ProxyHooks>, Vec<MenuItem>)>;
type Slot = Arc<Mutex<Option<Found>>>;

thread_local! {
    /// The menu now open: its key and its items' slot.
    static CACHE: RefCell<Option<(String, Slot)>> = const { RefCell::new(None) };
}

/// Requests an extension action or editor gave back, per target editor
/// (e.g. "Repeater:3"); the editor takes them on a later frame.
static EDITS: Mutex<Vec<(String, Vec<u8>)>> = Mutex::new(Vec::new());

/// The request an extension produced for `target`, if one arrived.
pub fn take_edit(target: &str) -> Option<Vec<u8>> {
    let mut edits = EDITS.lock();
    let at = edits.iter().position(|(t, _)| t == target)?;
    Some(edits.remove(at).1)
}

fn put_edit(target: &str, request: Vec<u8>) {
    EDITS.lock().push((target.to_string(), request));
}

/// Status lines a background extension action hands the UI. [`drain_status`]
/// takes them once per frame from `App::ui`.
static STATUS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The request last returned by an extension editor. Reading it does not
/// call the extension.
static EDITED_SNAPSHOT: Mutex<Option<Vec<u8>>> = Mutex::new(None);

const EXT_ACTION_FAILED: &str = "The extension action failed.";

/// Run `work` off the UI thread via [`webprobe_core::util::spawn_named`].
/// Returns as soon as the worker is started: the caller never waits on
/// extension IPC. A panic in `work` becomes a status line. `shared.wake()`
/// runs after `work` so the frame that drains the result is scheduled.
fn spawn_ext(shared: &Arc<Shared>, name: &'static str, work: impl FnOnce() + Send + 'static) {
    let shared = Arc::clone(shared);
    webprobe_core::util::spawn_named(name, move || {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).is_err() {
            STATUS.lock().push(EXT_ACTION_FAILED.to_string());
        }
        shared.wake();
    });
}

/// Status lines queued since the last drain, oldest first.
pub(crate) fn drain_status() -> Vec<String> {
    std::mem::take(&mut *STATUS.lock())
}

/// Latest request an extension editor produced, without an IPC round-trip.
/// The live UI reads the per-target queue ([`take_edit`]); this snapshot is
/// what the tests assert, so it is not part of the binary.
#[cfg(test)]
pub(crate) fn cached_edited_request() -> Option<Vec<u8>> {
    EDITED_SNAPSHOT.lock().clone()
}

fn remember_edited(target: &str, raw: Vec<u8>) {
    *EDITED_SNAPSHOT.lock() = Some(raw.clone());
    put_edit(target, raw);
}

/// Menu, hotkey and editor IPC off the UI thread. `shared.wake()` schedules
/// the frame that applies the result; `ctx.request_repaint()` covers a wake
/// that fell inside the coalesce window.
fn off_ui(shared: &Arc<Shared>, ctx: &egui::Context, work: impl FnOnce() + Send + 'static) {
    let ctx = ctx.clone();
    spawn_ext(shared, "ext-menu", move || {
        work();
        ctx.request_repaint();
    });
}

/// Offer the message to extension editors on a worker. The summary is a
/// status line drained by the UI; this function does not wait for it.
pub(crate) fn dispatch_open_in_editors(
    shared: &Arc<Shared>,
    ctx: &egui::Context,
    msg: MenuMessage,
    tool: String,
) {
    let ctx = ctx.clone();
    let shared_bg = Arc::clone(shared);
    spawn_ext(shared, "ext-editors", move || {
        let text = open_in_editors(&shared_bg, &msg, &tool);
        STATUS.lock().push(text);
        ctx.request_repaint();
    });
}

/// Read an extension editor's request on a worker. The UI takes the result
/// with [`take_edit`] and never waits on the extension's `ask` / `call`.
pub(crate) fn dispatch_edited_request(shared: &Arc<Shared>, ctx: &egui::Context, target: String) {
    let ctx = ctx.clone();
    let shared_bg = Arc::clone(shared);
    spawn_ext(shared, "ext-edited", move || {
        match edited_request(&shared_bg) {
            Some(raw) => remember_edited(&target, raw),
            None => STATUS
                .lock()
                .push("No extension editor has changed the request.".to_string()),
        }
        ctx.request_repaint();
    });
}

/// `hooks.refresh_tab` (process extensions: blocking `fetch_tab`) off the UI
/// thread. `tab_content` stays on the previous snapshot until the worker
/// stores the reply. `busy` clears however the worker ends, then
/// `shared.wake()` schedules the frame that reads the new snapshot.
pub(crate) fn refresh_tab_off_ui(
    hooks: Arc<dyn ProxyHooks>,
    busy: Arc<AtomicBool>,
    shared: Arc<Shared>,
    ctx: egui::Context,
) {
    spawn_ext(&shared, "ext-tab", move || {
        struct ClearOnExit(Arc<AtomicBool>);
        impl Drop for ClearOnExit {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let _clear = ClearOnExit(busy);
        hooks.refresh_tab();
        ctx.request_repaint();
    });
}

/// An item of the Proxy history, or of the crawler's when `crawled`, as a
/// menu message.
pub fn message_of(shared: &Shared, e: &HistEntry, crawled: bool) -> MenuMessage {
    let (list, loads) = if crawled {
        ("crawl", shared.crawl.items.loads())
    } else {
        ("history", shared.history.loads())
    };
    MenuMessage {
        request: e.req_raw.to_vec(),
        response: e.resp_raw.as_ref().map(|r| r.to_vec()),
        service: webprobe_core::ext_host::HttpService::new(&e.host, e.port, e.https),
        row: webprobe_core::ext_calls::row_name(list, loads, e.id),
        annotations: webprobe_core::ext_host::Annotations {
            notes: e.note.clone().unwrap_or_default(),
            highlight: e.highlight,
            ..Default::default()
        },
    }
}

/// The menu context of a WebSockets history row (Montoya
/// `WebSocketContextMenuEvent`). The invocation is `WEBSOCKET_HISTORY:client`
/// or `:server` for the message's direction; the one message carries the
/// connection's upgrade request as `request` and the message payload as
/// `response`.
/// Host, port and TLS flag of a WebSockets history row. A connection the
/// proxy has seen, live or closed since this session began, knows its TLS flag
/// and port; a row with no record of one (loaded from a project) has only
/// "host:port", where port 443 is taken to mean TLS (a guess, plain ws://
/// on 443 is rare) and no port means 80.
fn ws_menu_service(live: Option<(bool, u16)>, row_host: &str) -> (String, u16, bool) {
    let default = if live.is_some_and(|l| l.0) { 443 } else { 80 };
    let (host, port) = webprobe_core::net::split_h_p(row_host, default);
    let port = match live {
        Some((_, p)) if p != 0 => p,
        _ => port,
    };
    let tls = live.map_or(port == 443, |l| l.0);
    (host, port, tls)
}

pub fn ws_menu_context(shared: &Shared, e: &webprobe_core::net::WsEntry) -> MenuContext {
    // Live or closed: a closed socket keeps its TLS flag and port (#998).
    let live = shared.ws.service_of(e.socket);
    let (host, port, tls) = ws_menu_service(live, &e.host);
    let upgrade = shared.ws.history.upgrade_request(e.socket);
    let upgrade = upgrade.map(|r| r.payload.to_vec());
    // The handshake row was evicted: the connection's own record of its
    // upgrade request, live or closed (#650 item 6). Only a row the
    // connection records no longer cover (a reopened project) gets the
    // stand-in below.
    let upgrade = upgrade.or_else(|| {
        (e.socket != 0)
            .then(|| shared.ws.upgrade_of(e.socket))
            .flatten()
    });
    let upgrade = upgrade.unwrap_or_else(|| {
        format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n",
            e.host
        )
        .into_bytes()
    });
    let side = if e.direction == "client -> server" {
        "client"
    } else {
        "server"
    };
    MenuContext {
        tool: "Proxy".into(),
        invocation: format!("WEBSOCKET_HISTORY:{side}"),
        messages: vec![MenuMessage {
            request: upgrade,
            response: Some(e.payload.to_vec()),
            service: webprobe_core::ext_host::HttpService::new(&host, port, tls),
            row: webprobe_core::ext_calls::row_name("ws", shared.ws.history.loads(), e.id),
            annotations: shared
                .ws
                .annotations
                .lock()
                .get(&e.id)
                .cloned()
                .unwrap_or_default(),
        }],
        editor: None,
        ..Default::default()
    }
}

fn key(ctx: &MenuContext) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for m in &ctx.messages {
        m.request.hash(&mut h);
        m.response.hash(&mut h);
        // The target too: the same bytes sent to another host, port or
        // scheme are another menu (#997).
        m.service.host.hash(&mut h);
        m.service.port.hash(&mut h);
        m.service.secure.hash(&mut h);
        m.row.hash(&mut h);
        m.annotations.notes.hash(&mut h);
        m.annotations.highlight.hash(&mut h);
    }
    format!(
        "{}|{}|{:?}|{}",
        ctx.tool,
        ctx.invocation,
        ctx.editor,
        h.finish()
    )
}

/// The extensions' items for this menu (asked once per opened menu, on a
/// worker thread); `None` while they are on their way. `k` names the menu;
/// what `make` gives makes its context, on the worker.
fn items<Context: FnOnce() -> MenuContext + Send + 'static>(
    ui: &egui::Ui,
    shared: &Arc<Shared>,
    k: String,
    make: impl FnOnce() -> Context,
) -> Option<Found> {
    let slot = CACHE.with(|c| {
        c.borrow()
            .as_ref()
            .filter(|(ck, _)| *ck == k)
            .map(|(_, s)| Arc::clone(s))
    });
    if let Some(slot) = slot {
        return slot.lock().clone();
    }
    let exts: Vec<_> = webprobe_core::ext_host::active_hooks(shared)
        .into_iter()
        .filter(|e| e.ui().is_some_and(|u| u.menu_providers > 0))
        .collect();
    let slot: Slot = Arc::new(Mutex::new(None));
    if exts.is_empty() {
        *slot.lock() = Some(Vec::new());
    } else {
        let (fill, context) = (Arc::clone(&slot), make());
        off_ui(shared, ui.ctx(), move || {
            let ctx = context();
            let found: Found = exts
                .into_iter()
                .map(|e| {
                    let items = e.menu_items(&ctx);
                    (e, items)
                })
                .filter(|(_, items)| !items.is_empty())
                .collect();
            *fill.lock() = Some(found);
        });
    }
    CACHE.with(|c| *c.borrow_mut() = Some((k, Arc::clone(&slot))));

    slot.lock().clone()
}

/// Draw "Extensions > <extension> > items". A chosen item runs on a worker
/// thread; a request it sets arrives through [`take_edit`] for `target`
/// (None: the menu's messages are read-only). Nothing is drawn when no
/// extension adds items.
pub fn submenu(ui: &mut egui::Ui, shared: &Arc<Shared>, ctx: &MenuContext, target: Option<&str>) {
    let found = items(ui, shared, key(ctx), || {
        let ctx = ctx.clone();
        move || ctx
    });
    show_items(ui, shared, found, target);
}

/// [`submenu`] for an issue of a list in `tool` (Montoya `selectedIssues`).
pub fn issue_submenu(
    ui: &mut egui::Ui,
    shared: &Arc<Shared>,
    issue: &crate::scan::ScanIssue,
    tool: &'static str,
) {
    let id = issue.id;
    let key = format!(
        "{tool}|issue|{id}|{}|{}|{}|{}|{}",
        shared.history.loads(),
        issue.name,
        issue.sev,
        issue.confidence,
        issue.false_positive
    );
    let found = items(ui, shared, key, || {
        let shared = Arc::clone(shared);
        move || issue_context(&shared, id, tool)
    });
    show_items(ui, shared, found, None);
}

/// The context of an issue's menu. Where the issue is may have to be looked up
/// in the history, so not for the UI thread.
fn issue_context(shared: &Shared, id: u64, tool: &str) -> MenuContext {
    let issue = shared.issues.lock().iter().find(|i| i.id == id).cloned();
    let mut origins = webprobe_core::ext_host::IssueOrigins::new(shared);
    MenuContext {
        tool: tool.into(),
        invocation: "SCANNER_RESULTS".into(),
        issues: (issue.iter())
            .map(|i| webprobe_core::ext_host::issue_json(i, &mut origins))
            .collect(),
        ..Default::default()
    }
}

/// Most items of the site map that extensions are given for one menu, and most
/// bytes of their messages: all of it goes to each extension before the menu
/// can show what it adds.
pub(crate) const SITE_ITEMS: usize = 500;
const SITE_BYTES: usize = 4 * 1024 * 1024;

/// [`submenu`] for the items of the site map that `of` names. `find` looks
/// them up on the worker, with whether each is the crawler's.
pub(crate) fn site_submenu(
    ui: &mut egui::Ui,
    shared: &Arc<Shared>,
    invocation: &'static str,
    of: impl std::hash::Hash,
    find: impl FnOnce(&Shared) -> Vec<(bool, HistRow)> + Send + 'static,
) {
    use std::hash::Hasher;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    of.hash(&mut h);
    // A menu opened again is another menu: there may be new items, and other
    // notes on the ones it had.
    let frame = ui.ctx().cumulative_frame_nr();
    let opened = ui.data_mut(|d| {
        let id = egui::Id::unique("ext_site_menu");
        let (seen, opened) = d.get_temp_mut_or_default::<(u64, u64)>(id);
        if frame.wrapping_sub(*seen) > 1 {
            *opened = frame;
        }
        *seen = frame;
        *opened
    });
    let key = format!("Target|{invocation}|{opened}|{}", h.finish());
    let found = items(ui, shared, key, || {
        let shared = Arc::clone(shared);
        move || site_context(&shared, invocation, &find(&shared))
    });
    show_items(ui, shared, found, None);
}

fn site_context(shared: &Shared, invocation: &str, found: &[(bool, HistRow)]) -> MenuContext {
    let mut messages: Vec<MenuMessage> = Vec::new();
    let mut bytes = 0;
    for (crawled, e) in found.iter().take(SITE_ITEMS) {
        bytes += e.req_raw.len() + e.resp_raw.as_ref().map_or(0, |r| r.len());
        if bytes > SITE_BYTES && !messages.is_empty() {
            break;
        }
        messages.push(message_of(shared, e, *crawled));
    }
    if messages.len() < found.len() {
        shared.log(&format!(
            "Extensions menu: extensions were given the first {} of the site map items it is for",
            messages.len()
        ));
    }
    MenuContext {
        tool: "Target".into(),
        invocation: invocation.into(),
        messages,
        ..Default::default()
    }
}

fn show_items(ui: &mut egui::Ui, shared: &Arc<Shared>, found: Option<Found>, target: Option<&str>) {
    let Some(found) = found else {
        ui.separator();
        ui.add_enabled(false, egui::Button::new("Extensions (loading...)"));
        return;
    };
    if found.is_empty() {
        return;
    }
    ui.separator();
    ui.menu_button("Extensions", |ui| {
        for (ext, items) in &found {
            ui.menu_button(ext.extension_name(), |ui| {
                for it in items {
                    if ui.button(&it.label).clicked() {
                        let (ext, id, target) =
                            (Arc::clone(ext), it.id.clone(), target.map(str::to_string));
                        off_ui(shared, ui.ctx(), move || {
                            let outcome: MenuOutcome = ext.invoke_menu_item(&id);
                            if let (Some(t), Some(r)) = (target, outcome.request) {
                                put_edit(&t, r);
                            }
                        });
                        CACHE.with(|c| *c.borrow_mut() = None);
                        ui.close();
                    }
                }
            });
        }
    });
}

/// The keys of an extension hotkey (`Ctrl+Shift+U`) as a shortcut; `None`
/// when they do not name one key this app knows.
fn shortcut(keys: &str) -> Option<egui::KeyboardShortcut> {
    let chord = webprobe_core::ext_host::hotkey_chord(keys)?;
    let key = egui::Key::from_name(&chord.key)?;
    let mut modifiers = egui::Modifiers::NONE;
    if chord.ctrl {
        modifiers |= egui::Modifiers::CTRL;
    }
    if chord.shift {
        modifiers |= egui::Modifiers::SHIFT;
    }
    if chord.alt {
        modifiers |= egui::Modifiers::ALT;
    }
    if chord.meta {
        modifiers |= egui::Modifiers::MAC_CMD;
    }
    Some(egui::KeyboardShortcut::new(modifiers, key))
}

/// Hotkeys Montoya extensions registered for `context` (a `HotKeyContext`
/// name) or for no context. Call on every frame the context is live: its
/// editor has the keyboard, or its table is the one in use. A pressed
/// hotkey runs its handler on a worker thread with the message `make`
/// gives (asked only when a hotkey was pressed); a request the handler
/// sets arrives through [`take_edit`] for `target` (None: the message is
/// read-only).
pub fn hotkeys(
    ui: &egui::Ui,
    shared: &Arc<Shared>,
    context: &str,
    target: Option<&str>,
    make: impl FnOnce() -> Option<MenuContext>,
) {
    let mut make = Some(make);
    let mut message: Option<MenuContext> = None;
    for ext in webprobe_core::ext_host::active_hooks(shared) {
        let keys = ext.ui().map(|u| u.hotkeys).unwrap_or_default();
        for key in keys
            .iter()
            .filter(|k| k.context.is_empty() || k.context == context)
        {
            let Some(shortcut) = shortcut(&key.keys) else {
                continue;
            };
            if !ui.input_mut(|i| i.consume_shortcut(&shortcut)) {
                continue;
            }
            if let Some(make) = make.take() {
                message = make();
            }
            let Some(ctx) = message.clone() else {
                continue;
            };
            let (ext, id, target) = (Arc::clone(&ext), key.id.clone(), target.map(str::to_string));
            off_ui(shared, ui.ctx(), move || {
                let outcome: MenuOutcome = ext.invoke_hotkey(&id, &ctx);
                if let (Some(t), Some(r)) = (target, outcome.request) {
                    put_edit(&t, r);
                }
            });
        }
    }
}

/// "Extension editors" items of a request editor's menu, when a loaded
/// extension provides editors: send the message to them (they show in the
/// extension's window), or take back the request one changed (it arrives
/// through [`take_edit`] for `target`).
pub fn editor_items(
    ui: &mut egui::Ui,
    shared: &Arc<Shared>,
    msg: &MenuMessage,
    tool: &str,
    target: &str,
) {
    let any = webprobe_core::ext_host::active_hooks(shared)
        .iter()
        .any(|e| {
            e.ui()
                .is_some_and(|u| u.request_editors + u.response_editors > 0)
        });
    if !any {
        return;
    }
    ui.menu_button("Extension editors", |ui| {
        if ui
            .button("Open this message in extension editors")
            .clicked()
        {
            dispatch_open_in_editors(shared, ui.ctx(), msg.clone(), tool.to_string());
            ui.close();
        }
        if ui
            .button("Use the request edited in an extension editor")
            .clicked()
        {
            dispatch_edited_request(shared, ui.ctx(), target.to_string());
            ui.close();
        }
    });
}

/// Offer a message to every extension editor; a summary for a toast.
///
/// Blocks on each extension's editor IPC. The UI calls
/// [`dispatch_open_in_editors`] instead, which runs this on a worker.
pub fn open_in_editors(shared: &Shared, msg: &MenuMessage, tool: &str) -> String {
    let exts = webprobe_core::ext_host::active_hooks(shared);
    let mut shown = Vec::new();
    let mut idle = 0;
    for e in exts {
        if let Some(u) = e.ui() {
            let count = if tool.starts_with("WEBSOCKET_HISTORY") {
                u.ws_editors
            } else {
                u.request_editors + u.response_editors
            };
            if count == 0 {
                continue;
            }
            for t in e.open_in_editors(msg, tool) {
                if t.enabled {
                    shown.push(format!("{} ({})", t.caption, e.extension_name()));
                } else {
                    idle += 1;
                }
            }
            if u.headless {
                return "The extension editors cannot be shown: its JVM runs without a display."
                    .into();
            }
        }
    }
    match (shown.is_empty(), idle) {
        (true, 0) => "No loaded extension provides message editors.".into(),
        (true, _) => "No extension editor handles this message.".into(),
        (false, _) => format!("Opened in the extension window: {}", shown.join(", ")),
    }
}

/// The first request an extension editor changed.
///
/// Blocks on the extension. The UI calls [`dispatch_edited_request`], which
/// runs this on a worker; the frame reads the result with [`take_edit`].
pub fn edited_request(shared: &Shared) -> Option<Vec<u8>> {
    let exts = webprobe_core::ext_host::active_hooks(shared);
    exts.iter()
        .filter(|e| e.ui().is_some_and(|u| u.request_editors > 0))
        .find_map(|e| e.edited_request())
}

/// "Open in extension editors" for a WebSockets history row, when a loaded
/// extension registered a WebSocket message editor.
pub fn ws_editor_item(ui: &mut egui::Ui, shared: &Arc<Shared>, ctx: &MenuContext) {
    let any = webprobe_core::ext_host::active_hooks(shared)
        .iter()
        .any(|e| e.ui().is_some_and(|u| u.ws_editors > 0));
    if !any {
        return;
    }
    if let Some(msg) = ctx.messages.first()
        && ui.button("Open in extension editors").clicked()
    {
        dispatch_open_in_editors(shared, ui.ctx(), msg.clone(), ctx.invocation.clone());
        ui.close();
    }
}

#[cfg(test)]
mod tests {
    /// #1864: the menu of an issue names it to extensions, with the URL it is
    /// at, and no message.
    #[test]
    fn an_issue_menu_carries_the_issue() {
        let shared = Shared::in_memory();
        shared.issues.lock().push(crate::scan::ScanIssue {
            id: 5,
            name: "Reflected value".into(),
            sev: "low".into(),
            base_url: Some("https://a.test/x".into()),
            ..Default::default()
        });
        let ctx = issue_context(&shared, 5, "Target");
        assert_eq!((ctx.tool.as_str(), ctx.messages.len()), ("Target", 0));
        assert_eq!(ctx.issues.len(), 1);
        assert_eq!(ctx.issues[0]["name"], "Reflected value");
        assert_eq!(ctx.issues[0]["baseUrl"], "https://a.test/x");
        // Deleted while the menu was opening.
        assert!(issue_context(&shared, 6, "Target").issues.is_empty());
    }

    /// #1864: extensions get the messages of every site map item a menu is
    /// for, each with the row it is, up to a limit that is told.
    #[test]
    fn a_site_map_menu_carries_its_items() {
        let shared = Shared::in_memory();
        let row = |id: u64| HistEntry {
            id,
            host: "h.test".into(),
            port: 80,
            path: format!("/{id}"),
            req_raw: format!("GET /{id} HTTP/1.1\r\n\r\n").into_bytes().into(),
            ..Default::default()
        };
        for id in 1..=SITE_ITEMS as u64 + 1 {
            shared.history.push(row(id));
        }
        shared.crawl.items.push(row(1));
        let entry = |id| (false, shared.history.entry(id).unwrap());
        let crawled = (true, shared.crawl.items.entry(1).unwrap());
        let ctx = site_context(&shared, "SITE_MAP_TABLE", &[entry(2), crawled]);
        assert_eq!(
            (ctx.tool.as_str(), ctx.invocation.as_str()),
            ("Target", "SITE_MAP_TABLE")
        );
        let requests: Vec<&[u8]> = ctx.messages.iter().map(|m| &m.request[..]).collect();
        assert_eq!(
            requests,
            [
                &b"GET /2 HTTP/1.1\r\n\r\n"[..],
                &b"GET /1 HTTP/1.1\r\n\r\n"[..]
            ]
        );
        assert_ne!(ctx.messages[0].row, ctx.messages[1].row);
        let told = |shared: &Shared| {
            let events = shared.events.lock();
            events
                .iter()
                .any(|l| l.contains("were given the first 500"))
        };
        assert!(!told(&shared));
        let all: Vec<_> = (1..=SITE_ITEMS as u64 + 1).map(entry).collect();
        let ctx = site_context(&shared, "SITE_MAP_TREE", &all);
        assert_eq!(ctx.messages.len(), SITE_ITEMS);
        assert!(told(&shared));
    }

    /// #1864: an item's menu message names its row, and a note given since is
    /// another menu.
    #[test]
    fn a_menu_message_names_its_row() {
        let shared = Shared::in_memory();
        let mut entry = HistEntry {
            id: 9,
            note: Some("mine".into()),
            highlight: Some(2),
            ..Default::default()
        };
        let of = |e: &HistEntry, crawled| MenuContext {
            messages: vec![message_of(&shared, e, crawled)],
            ..Default::default()
        };
        let first = of(&entry, false);
        let message = &first.messages[0];
        let loads = shared.history.loads();
        assert_eq!(message.row, format!("history:{loads}:9"));
        assert_eq!(message.annotations.notes, "mine");
        assert_eq!(message.annotations.highlight, Some(2));
        assert!(of(&entry, true).messages[0].row.starts_with("crawl:"));
        entry.note = None;
        assert_ne!(key(&first), key(&of(&entry, false)));
    }

    use super::*;
    use std::sync::{Condvar, Mutex as StdMutex};
    use std::time::{Duration, Instant};

    fn lock_tests() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: StdMutex<()> = StdMutex::new(());
        LOCK.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// #667: a live ws:// connection on port 443 is not TLS; a closed
    /// connection's row falls back to the port.
    #[test]
    fn ws_menu_service_trusts_the_live_tls_flag() {
        assert_eq!(
            ws_menu_service(Some((false, 443)), "h.test:443"),
            ("h.test".to_string(), 443, false)
        );
        assert_eq!(
            ws_menu_service(Some((true, 8443)), "h.test:8443"),
            ("h.test".to_string(), 8443, true)
        );
        assert_eq!(
            ws_menu_service(None, "h.test:443"),
            ("h.test".to_string(), 443, true)
        );
        assert_eq!(
            ws_menu_service(None, "h.test"),
            ("h.test".to_string(), 80, false)
        );
    }

    /// #997: the same message to another host, port or TLS setting is another
    /// menu, so the cache does not hand one target's items to another.
    #[test]
    fn menu_key_tells_targets_apart() {
        let ctx = |host: &str, port: u16, secure: bool| MenuContext {
            tool: "Proxy".into(),
            invocation: "WEBSOCKET_HISTORY:client".into(),
            messages: vec![MenuMessage {
                request: b"GET /chat HTTP/1.1\r\n\r\n".to_vec(),
                response: Some(b"hi".to_vec()),
                service: webprobe_core::ext_host::HttpService::new(host, port, secure),
                ..Default::default()
            }],
            editor: None,
            ..Default::default()
        };
        let base = key(&ctx("a.test", 80, false));
        assert_eq!(base, key(&ctx("a.test", 80, false)));
        assert_ne!(base, key(&ctx("b.test", 80, false)), "host");
        assert_ne!(base, key(&ctx("a.test", 8080, false)), "port");
        assert_ne!(base, key(&ctx("a.test", 80, true)), "TLS");
    }

    struct Gate {
        ready: StdMutex<bool>,
        cv: Condvar,
    }

    impl Gate {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                ready: StdMutex::new(false),
                cv: Condvar::new(),
            })
        }

        fn signal(&self) {
            let mut guard = self.ready.lock().unwrap();
            *guard = true;
            self.cv.notify_all();
        }

        fn wait(&self) {
            let guard = self.ready.lock().unwrap();
            let (guard, result) = self
                .cv
                .wait_timeout_while(guard, Duration::from_secs(2), |ready| !*ready)
                .unwrap();
            assert!(!result.timed_out() && *guard, "gate was not opened");
        }
    }

    struct BlockingTab {
        entered: Arc<Gate>,
        release: Arc<Gate>,
        text: StdMutex<String>,
    }

    impl ProxyHooks for BlockingTab {
        fn extension_name(&self) -> &str {
            "blocking-tab"
        }
        fn refresh_tab(&self) {
            self.entered.signal();
            self.release.wait();
            *self.text.lock().unwrap() = "fresh".into();
        }
        fn tab_content(&self) -> String {
            self.text.lock().unwrap().clone()
        }
    }

    fn shared_with_waker() -> (Arc<Shared>, Arc<std::sync::atomic::AtomicUsize>) {
        let shared = Shared::in_memory();
        let wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&wakes);
        shared.set_waker(Arc::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        }));
        (shared, wakes)
    }

    #[test]
    fn status_dispatch_returns_before_ipc_and_delivers_on_drain() {
        let _guard = lock_tests();
        let _ = drain_status();
        let (shared, wakes) = shared_with_waker();
        let release = Gate::new();
        let entered = Gate::new();
        let release_bg = Arc::clone(&release);
        let entered_bg = Arc::clone(&entered);
        let started = Instant::now();
        spawn_ext(&shared, "ext-ipc-test", move || {
            entered_bg.signal();
            release_bg.wait();
            STATUS
                .lock()
                .push("Opened in the extension window: Demo".into());
        });
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "dispatch blocked the caller for {}ms",
            started.elapsed().as_millis()
        );
        entered.wait();
        assert!(
            drain_status().is_empty(),
            "status delivered while the extension call was still in flight"
        );
        assert_eq!(
            wakes.load(Ordering::SeqCst),
            0,
            "woke before the call finished"
        );
        release.signal();
        assert!(webprobe_core::util::wait_for_workers(
            |name| name == "ext-ipc-test",
            Duration::from_secs(2)
        ));
        assert_eq!(
            drain_status(),
            vec!["Opened in the extension window: Demo".to_string()]
        );
        assert!(
            wakes.load(Ordering::SeqCst) >= 1,
            "shared.wake() was not called"
        );
    }

    #[test]
    fn edited_request_refresh_keeps_the_cached_snapshot_until_ipc_finishes() {
        let _guard = lock_tests();
        let _ = drain_status();
        let (shared, wakes) = shared_with_waker();
        assert!(cached_edited_request().is_none());
        let release = Gate::new();
        let entered = Gate::new();
        let release_bg = Arc::clone(&release);
        let entered_bg = Arc::clone(&entered);
        let raw = b"GET /edited HTTP/1.1\r\n\r\n".to_vec();
        let started = Instant::now();
        let raw_bg = raw.clone();
        spawn_ext(&shared, "ext-edited-test", move || {
            entered_bg.signal();
            release_bg.wait();
            remember_edited("Repeater:7", raw_bg);
        });
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "edited-request dispatch blocked the caller for {}ms",
            started.elapsed().as_millis()
        );
        entered.wait();
        assert!(
            cached_edited_request().is_none(),
            "snapshot updated while the extension call was still in flight"
        );
        release.signal();
        assert!(webprobe_core::util::wait_for_workers(
            |name| name == "ext-edited-test",
            Duration::from_secs(2)
        ));
        assert_eq!(cached_edited_request().as_deref(), Some(raw.as_slice()));
        assert_eq!(take_edit("Repeater:7").as_deref(), Some(raw.as_slice()));
        assert!(wakes.load(Ordering::SeqCst) >= 1);

        let (shared, wakes) = shared_with_waker();
        dispatch_edited_request(&shared, &egui::Context::default(), "Repeater:9".into());
        assert!(webprobe_core::util::wait_for_workers(
            |name| name == "ext-edited",
            Duration::from_secs(2)
        ));
        assert_eq!(
            drain_status(),
            vec!["No extension editor has changed the request.".to_string()]
        );
        assert!(
            wakes.load(Ordering::SeqCst) >= 1,
            "the empty-editor result did not wake the UI"
        );
    }

    #[test]
    fn tab_refresh_reads_the_cached_snapshot_until_the_background_fetch_finishes() {
        let _guard = lock_tests();
        let _ = drain_status();
        let (shared, wakes) = shared_with_waker();
        let entered = Gate::new();
        let release = Gate::new();
        let tab = Arc::new(BlockingTab {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            text: StdMutex::new(String::new()),
        });
        let hooks: Arc<dyn ProxyHooks> = tab.clone();
        let busy = Arc::new(AtomicBool::new(true));
        let started = Instant::now();
        refresh_tab_off_ui(
            hooks,
            Arc::clone(&busy),
            Arc::clone(&shared),
            egui::Context::default(),
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "tab refresh blocked the caller for {}ms",
            started.elapsed().as_millis()
        );
        entered.wait();
        assert!(
            busy.load(Ordering::SeqCst),
            "busy cleared before refresh_tab returned"
        );
        assert_eq!(tab.tab_content(), "");
        release.signal();
        assert!(webprobe_core::util::wait_for_workers(
            |name| name == "ext-tab",
            Duration::from_secs(2)
        ));
        assert!(!busy.load(Ordering::SeqCst));
        assert_eq!(tab.tab_content(), "fresh");
        assert!(
            wakes.load(Ordering::SeqCst) >= 1,
            "tab refresh did not wake the UI"
        );
    }
}
