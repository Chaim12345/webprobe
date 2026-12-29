//! What a message of Proxy > WebSockets history offers besides Repeater: its
//! row menu, its notes and its highlight.

use std::sync::Arc;

use eframe::egui::{self, RichText, Ui};

use crate::confirm::{self, Confirm};
use crate::intruder_results::highlight_menu;
use crate::net::{Shared, WsRow, split_h_p};
use crate::theme;

/// The rows of the menu, by what they do.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WsCommand {
    Scope,
    Repeater,
    Comparer,
    Decoder,
    Highlight(Option<u8>),
    Clear,
    CopyUrl,
    CopyMessage,
}

/// The menu of a message's row, but for what extensions add.
pub fn row_items(ui: &mut Ui) -> Option<WsCommand> {
    let mut picked = None;
    let mut item = |ui: &mut Ui, label: &str, command| {
        if ui.button(RichText::new(label).size(13.0)).clicked() {
            picked = Some(command);
            ui.close();
        }
    };
    item(ui, "Add to scope", WsCommand::Scope);
    ui.separator();
    item(ui, "Send to Repeater", WsCommand::Repeater);
    item(ui, "Send to Comparer", WsCommand::Comparer);
    item(ui, "Send to Decoder", WsCommand::Decoder);
    ui.separator();
    let colour = highlight_menu(ui);
    item(ui, "Clear history", WsCommand::Clear);
    ui.separator();
    item(ui, "Copy URL", WsCommand::CopyUrl);
    item(ui, "Copy message", WsCommand::CopyMessage);
    colour.map(WsCommand::Highlight).or(picked)
}

/// Do `command` for message `e`, whose connection was opened on `url`.
pub fn run(app: &mut crate::App, ctx: &egui::Context, e: &WsRow, url: &str, command: WsCommand) {
    let shared = app.shared.clone();
    match command {
        WsCommand::Scope => {
            let (tls, port) = (shared.ws.service_of(e.socket)).unwrap_or((false, 0));
            let default = if tls { 443 } else { 80 };
            let (host, named) = split_h_p(&e.host, default);
            let port = if port == 0 { named } else { port };
            shared.scope.lock().add_origin(tls, &host, port);
            webprobe_core::ext_host::scope_changed(&shared);
            shared.log(&format!("Added {host} to target scope"));
        }
        // The table's own: it is what the button beside the message does.
        WsCommand::Repeater => {}
        WsCommand::Comparer => {
            app.comparer.push_bytes(&e.payload);
            app.sent_to_tool(crate::nav::Tab::Comparer);
        }
        WsCommand::Decoder => {
            app.decoder.input = e.payload.to_vec();
            app.sent_to_tool(crate::nav::Tab::Decoder);
        }
        WsCommand::Highlight(colour) => shared.ws.annotate(e.id, |a| a.highlight = colour),
        WsCommand::Clear => confirm::open(ctx, clear_id()),
        WsCommand::CopyUrl => ctx.copy_text(url.to_string()),
        WsCommand::CopyMessage => ctx.copy_text(e.text().into_owned()),
    }
}

fn clear_id() -> egui::Id {
    egui::Id::unique("confirm_clear_ws_history")
}

/// The question that Clear history asks, while it is open.
pub fn confirm_clear(shared: &Shared, ctx: &egui::Context) {
    if confirm::show(ctx, clear_id(), || {
        let n = (shared.ws.history)
            .select(|e| e.direction != "handshake")
            .len();
        Confirm::remove(
            "Clear WebSockets history",
            n,
            "WebSocket message",
            "WebSocket messages",
        )
    }) {
        shared.ws.clear_history();
    }
}

/// The notes on message `id`, to read and to write.
pub fn notes_field(ui: &mut Ui, shared: &Arc<Shared>, id: u64) {
    let mut text = shared.ws.annotation(id).notes;
    ui.horizontal(|ui| {
        ui.add_space(6.0);
        ui.label(RichText::new("Notes:").size(12.5).color(theme::ink_dim()));
        let field = egui::TextEdit::singleline(&mut text)
            .id_salt("ws_notes")
            .desired_width(ui.available_width() - 8.0);
        if ui.add(field).changed() {
            shared.ws.annotate(id, |a| a.notes = text);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(id: u64, direction: &str, payload: &[u8]) -> webprobe_core::net::WsEntry {
        webprobe_core::net::WsEntry {
            id,
            ts: 1,
            host: "ws.test:8443".into(),
            direction: direction.into(),
            opcode: "binary".into(),
            payload: payload.to_vec().into(),
            socket: 0,
        }
    }

    #[test]
    fn a_message_goes_to_the_tools_as_its_bytes() {
        let shared = Shared::in_memory();
        (shared.ws.history).push(message(1, "client -> server", &[0xff, b'a']));
        let e = shared.ws.history.row(1).unwrap();
        let mut app = crate::App::new(shared.clone());
        let ctx = egui::Context::default();
        let mut run = |command| run(&mut app, &ctx, &e, "", command);
        run(WsCommand::Decoder);
        run(WsCommand::Comparer);
        run(WsCommand::Scope);
        run(WsCommand::Highlight(Some(3)));
        assert_eq!(app.decoder.input, [0xff, b'a']);
        assert_eq!(app.comparer.items.len(), 1);
        use crate::nav::Tab;
        assert_eq!(app.shell.arrivals, [Tab::Decoder, Tab::Comparer]);
        let scope = shared.scope.lock();
        assert!(scope.in_scope_exchange(false, "ws.test", 8443, "/chat"));
        assert!(!scope.in_scope_exchange(false, "ws.test", 80, "/chat"));
        assert_eq!(shared.ws.annotation(1).highlight, Some(3));
    }
}
