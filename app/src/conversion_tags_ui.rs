//! The desktop side of conversion tags (`webprobe_core::conversion_tags`):
//! the "Expand conversion tags" switches, the "Conversion tags" submenu of the
//! request editors and the "Show expanded" preview.

use std::sync::Arc;

use eframe::egui::{self, Ui};
use webprobe_core::conversion_tags::{self as tags, TagTool};
use webprobe_core::decoder_ops::{self, Op};
use webprobe_core::{tool_settings, util};

use crate::App;
use crate::dialog::WindowExt as _;

/// The most of a preview that is laid out: a text view of megabytes would
/// stall every frame.
const PREVIEW_SHOWN: usize = 64 * 1024;

/// The tool's "Expand conversion tags" project setting.
pub(crate) fn switch(app: &App, ui: &mut Ui, tool: TagTool) {
    let mut on = tags::switched_on(&app.shared, tool);
    let response = ui
        .checkbox(&mut on, "Expand conversion tags")
        .on_hover_text("Replace tags such as <@base64-encode>text</@base64-encode> when sending");
    if response.changed() {
        let mut settings = tool_settings::get(&app.shared);
        match tool {
            TagTool::Repeater => settings.repeater_expand_tags = on,
            TagTool::Intruder => settings.intruder_expand_tags = on,
        }
        tool_settings::set(&app.shared, settings);
    }
}

/// What was picked in the "Conversion tags" submenu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Choice {
    Wrap(Op),
    ShowExpanded,
}

fn entry(ui: &mut Ui, op: Op, enabled: bool, out: &mut Option<Choice>) {
    let button = egui::Button::new(tags::name_of(op)).wrap_mode(egui::TextWrapMode::Extend);
    if ui.add_enabled(enabled, button).clicked() {
        ui.close();
        *out = Some(Choice::Wrap(op));
    }
}

/// The "Conversion tags" submenu, made from the Decoder's operation list.
/// The wrapping entries need a selection.
pub(crate) fn submenu(ui: &mut Ui, has_selection: bool) -> Option<Choice> {
    let mut out = None;
    ui.menu_button("Conversion tags", |ui| {
        for (title, suffix) in [("Encode", "-encode"), ("Decode", "-decode")] {
            ui.menu_button(title, |ui| {
                for (name, op) in decoder_ops::OP_NAMES {
                    if name.ends_with(suffix) {
                        entry(ui, *op, has_selection, &mut out);
                    }
                }
            });
        }
        ui.menu_button("Hash", |ui| {
            egui::ScrollArea::vertical()
                .max_height(400.0)
                .show(ui, |ui| {
                    for op in decoder_ops::hash_menu_ops() {
                        entry(ui, op, has_selection, &mut out);
                    }
                });
        });
        // What is neither: ROT13 and the short digest names.
        for (name, op) in decoder_ops::OP_NAMES {
            if !name.ends_with("-encode") && !name.ends_with("-decode") {
                entry(ui, *op, has_selection, &mut out);
            }
        }
        ui.separator();
        if ui.button("Show expanded").clicked() {
            ui.close();
            out = Some(Choice::ShowExpanded);
        }
    });
    out
}

fn preview_id() -> egui::Id {
    egui::Id::unique("conversion_tags_preview")
}

/// What `request` expands to, as a send with the switch on would put it, or
/// why it cannot be expanded.
fn preview_text(request: &str, update_content_length: bool) -> String {
    let bytes = util::restore_binary_body(request.as_bytes());
    match tags::expand(&bytes).map(tags::changed) {
        Ok(Some(out)) if update_content_length => {
            String::from_utf8_lossy(&util::update_content_length(&out)).into_owned()
        }
        Ok(Some(out)) => String::from_utf8_lossy(&out).into_owned(),
        Ok(None) => request.to_string(),
        Err(e) => format!("Cannot expand: {e}"),
    }
}

/// Open the preview of `request`. It is worked out once, here.
pub(crate) fn show_expanded(ctx: &egui::Context, request: &str, update_content_length: bool) {
    let mut text = preview_text(request, update_content_length);
    if text.len() > PREVIEW_SHOWN {
        let mut cut = PREVIEW_SHOWN;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("\n[the rest is not shown]");
    }
    ctx.data_mut(|d| d.insert_temp(preview_id(), Arc::new(text)));
}

/// The preview window; called every frame.
pub(crate) fn preview_window(ctx: &egui::Context) {
    let Some(text) = ctx.data(|d| d.get_temp::<Arc<String>>(preview_id())) else {
        return;
    };
    let mut open = true;
    crate::dialog::window("Expanded request")
        .default_size([640.0, 420.0])
        .show_dialog(ctx, &mut open, |ui| {
            egui::ScrollArea::both().show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut text.as_str())
                        .code_editor()
                        .desired_width(f32::INFINITY),
                );
            });
        });
    if !open {
        ctx.data_mut(|d| d.remove::<Arc<String>>(preview_id()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repeater_ops::{RepAction, apply_action};
    use webprobe_core::net;

    fn repeater(request: &str) -> App {
        let app = App::new(net::Shared::in_memory());
        let tab = crate::repeater_ops::new_tab(1, "h.test", 80, false, request.into());
        *app.shared.repeaters.lock() = vec![tab];
        app
    }

    #[test]
    fn a_tag_from_the_menu_wraps_the_selection() {
        let mut app = repeater("GET /?a=hi HTTP/1.1");
        let ctx = egui::Context::default();
        app.repeater.sel = 0;
        app.repeater.req_pane.sel = Some((8, 10));
        apply_action(&mut app, &ctx, RepAction::WrapTag(Op::Base64Encode));
        assert_eq!(
            app.shared.repeaters.lock()[0].request,
            "GET /?a=<@base64-encode>hi</@base64-encode> HTTP/1.1"
        );
    }

    #[test]
    fn the_preview_shows_the_expanded_request_and_keeps_the_editor() {
        let request = "POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\n<@rot13>abc</@rot13>";
        assert_eq!(
            preview_text(request, true),
            "POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nnop"
        );
        assert!(preview_text("<@md5>", true).starts_with("Cannot expand:"));
        let mut app = repeater(request);
        let ctx = egui::Context::default();
        apply_action(&mut app, &ctx, RepAction::ShowExpanded);
        assert!(
            ctx.data(|d| d.get_temp::<Arc<String>>(preview_id()))
                .is_some()
        );
        assert_eq!(app.shared.repeaters.lock()[0].request, request);
    }

    #[test]
    fn the_switch_is_off_until_set_and_is_kept_per_tool() {
        let app = repeater("GET / HTTP/1.1");
        assert!(!tags::switched_on(&app.shared, TagTool::Repeater));
        assert!(!tags::switched_on(&app.shared, TagTool::Intruder));
    }
}
