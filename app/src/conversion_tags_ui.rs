//! The desktop side of conversion tags (`webprobe_core::conversion_tags`):
//! the "Expand conversion tags" switches, the "Conversion tags" submenu of the
//! request editors, the "Show expanded" preview and the window in which the
//! user defines tags of their own.

use std::sync::{Arc, Mutex, PoisonError};

use eframe::egui::{self, Ui};
use webprobe_core::conversion_tags::{self as tags, CustomTag, TagTool};
use webprobe_core::decoder_ops::{self, Op};
use webprobe_core::{tool_settings, util};

use crate::App;
use crate::dialog::WindowExt as _;

/// The most of a preview that is laid out: a text view of megabytes would
/// stall every frame.
const PREVIEW_SHOWN: usize = 64 * 1024;

/// The place's "Expand conversion tags" project setting.
pub(crate) fn switch(app: &App, ui: &mut Ui, tool: TagTool) {
    let mut on = tags::switched_on(&app.shared, tool);
    let (label, hover) = match tool {
        TagTool::Repeater | TagTool::Intruder => (
            "Expand conversion tags",
            "Replace tags such as <@base64-encode>text</@base64-encode> when sending",
        ),
        TagTool::MatchReplace => (
            "Expand conversion tags in the replacements of request rules",
            "Tags such as <@base64-encode>$1</@base64-encode> in a rule's replacement are \
             converted. A regex group is converted as text; the message itself is never \
             read for tags",
        ),
        TagTool::SessionRules => (
            "Expand conversion tags in the values rules set",
            "Tags in the value of rules that set a header, a cookie or a parameter are \
             converted, for every tool the rule is for. {name} from a macro and \
             {request:body}, {request:method}, {request:path}, {request:header:Name} and \
             {request:param:name} are filled in as text, never read for tags",
        ),
    };
    let response = ui.checkbox(&mut on, label).on_hover_text(hover);
    if response.changed() {
        let mut settings = tool_settings::get(&app.shared);
        match tool {
            TagTool::Repeater => settings.repeater_expand_tags = on,
            TagTool::Intruder => settings.intruder_expand_tags = on,
            TagTool::MatchReplace => settings.match_replace_expand_tags = on,
            TagTool::SessionRules => settings.session_rules_expand_tags = on,
        }
        tool_settings::set(&app.shared, settings);
    }
}

fn session_id() -> egui::Id {
    egui::Id::unique("conversion_tags_session")
}

/// Let the request editors' menus list the project's own tags: a menu is
/// given a `Ui`, not the session.
pub(crate) fn publish(ctx: &egui::Context, shared: &Arc<webprobe_core::net::Shared>) {
    ctx.data_mut(|d| d.insert_temp(session_id(), shared.clone()));
}

/// The session [`publish`] last gave.
pub(crate) fn session(ctx: &egui::Context) -> Option<Arc<webprobe_core::net::Shared>> {
    ctx.data(|d| d.get_temp(session_id()))
}

/// A tag that is not a Decoder operation, by its place in its list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Named {
    /// One of the tags with arguments (`tags::built_in`).
    WithArguments(usize),
    /// One of the project's own tags.
    Own(usize),
}

/// What was picked in the "Conversion tags" submenu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Choice {
    Wrap(Op),
    WrapNamed(Named),
    ShowExpanded,
    /// "My tags > Edit...".
    EditOwn,
}

/// `text` inside the tag `named`, its arguments written as examples to
/// fill in. `None` when the list changed under the menu.
pub(crate) fn wrap_named(app: &App, named: Named, text: &str) -> Option<String> {
    match named {
        Named::WithArguments(i) => tags::built_in()
            .nth(i)
            .map(|(name, example, _)| tags::wrap_named(name, example, text)),
        Named::Own(i) => tool_settings::with(&app.shared, |settings| {
            settings
                .custom_tags
                .get(i)
                .map(|tag| tags::wrap_custom(tag, text))
        }),
    }
}

fn entry(ui: &mut Ui, op: Op, enabled: bool, out: &mut Option<Choice>) {
    let button = egui::Button::new(tags::name_of(op)).wrap_mode(egui::TextWrapMode::Extend);
    if ui.add_enabled(enabled, button).clicked() {
        ui.close();
        *out = Some(Choice::Wrap(op));
    }
}

/// The "Conversion tags" submenu, made from the Decoder's operation list,
/// the tags with arguments and the project's own tags. The wrapping entries
/// need a selection.
pub(crate) fn submenu(ui: &mut Ui, has_selection: bool) -> Option<Choice> {
    let mut out = None;
    ui.menu_button("Conversion tags", |ui| {
        ui.menu_button("With arguments", |ui| {
            for (i, (name, example, about)) in tags::built_in().enumerate() {
                let label = tags::wrap_named(name, example, "").replace("</@", " ... </@");
                let button = egui::Button::new(label).wrap_mode(egui::TextWrapMode::Extend);
                if ui
                    .add_enabled(has_selection, button)
                    .on_hover_text(about)
                    .clicked()
                {
                    ui.close();
                    out = Some(Choice::WrapNamed(Named::WithArguments(i)));
                }
            }
        });
        ui.menu_button("My tags", |ui| {
            let shared: Option<Arc<webprobe_core::net::Shared>> =
                ui.ctx().data(|d| d.get_temp(session_id()));
            let own: Vec<(String, String)> = shared.map_or_else(Vec::new, |shared| {
                tool_settings::with(&shared, |settings| {
                    settings
                        .custom_tags
                        .iter()
                        .map(|t| (t.name.clone(), t.note.clone()))
                        .collect()
                })
            });
            for (i, (name, note)) in own.iter().enumerate() {
                let button = egui::Button::new(name).wrap_mode(egui::TextWrapMode::Extend);
                let mut shown = ui.add_enabled(has_selection, button);
                if !note.is_empty() {
                    shown = shown.on_hover_text(note);
                }
                if shown.clicked() {
                    ui.close();
                    out = Some(Choice::WrapNamed(Named::Own(i)));
                }
            }
            if !own.is_empty() {
                ui.separator();
            }
            if ui.button("Edit...").clicked() {
                ui.close();
                out = Some(Choice::EditOwn);
            }
        });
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
fn preview_text(library: &tags::Library, request: &str, update_content_length: bool) -> String {
    let bytes = util::restore_binary_body(request.as_bytes());
    match tags::expand_with(&bytes, library).map(tags::changed) {
        Ok(Some(out)) if update_content_length => {
            String::from_utf8_lossy(&util::update_content_length(&out)).into_owned()
        }
        Ok(Some(out)) => String::from_utf8_lossy(&out).into_owned(),
        Ok(None) => request.to_string(),
        Err(e) => format!("Cannot expand: {e}"),
    }
}

/// Open the preview of `request`. It is worked out once, here.
pub(crate) fn show_expanded(
    app: &App,
    ctx: &egui::Context,
    request: &str,
    update_content_length: bool,
) {
    let library = tags::library(&app.shared);
    let mut text = preview_text(&library, request, update_content_length);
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

// ---------- The user's own tags ----------

/// The window's state. It lives in the egui context, like the preview.
#[derive(Default)]
struct Editor {
    open: bool,
    /// The tag being edited: its place in the list, or none for a new one.
    at: Option<usize>,
    name: String,
    params: String,
    body: String,
    note: String,
    /// What the last save, removal or trial said.
    message: String,
    /// "Try it": the text between the tags, and the result.
    sample: String,
    result: String,
}

type EditorSlot = Arc<Mutex<Editor>>;

fn editor(ctx: &egui::Context) -> EditorSlot {
    ctx.data_mut(|d| {
        d.get_temp_mut_or_default::<EditorSlot>(egui::Id::unique("conversion_tags_editor"))
            .clone()
    })
}

/// Open the window in which the user's own tags are defined.
pub(crate) fn edit_own(ctx: &egui::Context) {
    let slot = editor(ctx);
    slot.lock().unwrap_or_else(PoisonError::into_inner).open = true;
}

impl Editor {
    fn load(&mut self, at: Option<usize>, tag: &CustomTag) {
        self.at = at;
        self.name.clone_from(&tag.name);
        self.params = tag.params.join(", ");
        self.body.clone_from(&tag.body);
        self.note.clone_from(&tag.note);
        self.message.clear();
        self.result.clear();
    }

    fn tag(&self) -> CustomTag {
        CustomTag {
            name: self.name.trim().to_string(),
            params: self
                .params
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_string)
                .collect(),
            body: self.body.clone(),
            note: self.note.trim().to_string(),
        }
    }

    /// The project's tags with the edited one in its place or at the end.
    fn list_with(&self, own: &[CustomTag]) -> (Vec<CustomTag>, usize) {
        let mut all = own.to_vec();
        match self.at.filter(|i| *i < all.len()) {
            Some(i) => {
                all[i] = self.tag();
                (all, i)
            }
            None => {
                all.push(self.tag());
                let last = all.len() - 1;
                (all, last)
            }
        }
    }

    /// Save the edited tag; nothing is saved that cannot be used.
    fn save(&mut self, shared: &webprobe_core::net::Shared) {
        let mut settings = tool_settings::get(shared);
        let (all, at) = self.list_with(&settings.custom_tags);
        let name = all[at].name.clone();
        let library = tags::Library::new(&all);
        if let Some((_, problem)) = library.problems().into_iter().find(|(n, _)| *n == name) {
            self.message = format!("Not saved: {problem}.");
            return;
        }
        settings.custom_tags = all;
        tool_settings::set(shared, settings);
        self.at = Some(at);
        self.message = "Saved with the project.".into();
    }

    /// What a use of the edited tag around the sample makes, saved or not.
    fn try_it(&mut self, own: &[CustomTag]) {
        let (all, at) = self.list_with(own);
        let tag = &all[at];
        let request = tags::wrap_custom(tag, &self.sample);
        self.result = match tags::expand_with(request.as_bytes(), &tags::Library::new(&all)) {
            Ok(out) => format!("{request}\ngives\n{}", String::from_utf8_lossy(&out)),
            Err(e) => format!("{request}\n{e}"),
        };
    }
}

fn labelled(ui: &mut Ui, name: &str, text: &mut String, hint: &str) {
    ui.horizontal(|ui| {
        ui.label(name);
        let out = ui.add(
            egui::TextEdit::singleline(text)
                .id_salt(name)
                .hint_text(hint)
                .desired_width(f32::INFINITY),
        );
        out.widget_info(|| egui::WidgetInfo::labeled(egui::accesskit::Role::TextInput, true, name));
    });
}

/// The "My conversion tags" window; called every frame.
pub(crate) fn own_tags_window(app: &App, ctx: &egui::Context) {
    let slot = editor(ctx);
    let mut editor = slot.lock().unwrap_or_else(PoisonError::into_inner);
    if !editor.open {
        return;
    }
    let own = tool_settings::with(&app.shared, |settings| settings.custom_tags.clone());
    let library = tags::library(&app.shared);
    let mut open = true;
    crate::dialog::window("My conversion tags")
        .default_pos(crate::theme::window_pos(ctx))
        .default_size([720.0, 480.0])
        .show_dialog(ctx, &mut open, |ui| {
            ui.label(
                "A tag of your own stands for other tags. In its definition $input is the text \
                 between the tags, $name is an argument, and $$ is a dollar sign. It is saved \
                 with the project. It is text, not a program: opening a project runs nothing.",
            );
            ui.separator();
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.set_width(180.0);
                    egui::ScrollArea::vertical()
                        .id_salt("own-tags")
                        .max_height(300.0)
                        .show(ui, |ui| {
                            for (i, tag) in own.iter().enumerate() {
                                let broken = library.problem(&tag.name).is_some();
                                let label = if broken {
                                    format!("{} (cannot be used)", tag.name)
                                } else {
                                    tag.name.clone()
                                };
                                if ui.selectable_label(editor.at == Some(i), label).clicked() {
                                    editor.load(Some(i), tag);
                                }
                            }
                        });
                    if ui.button("New tag").clicked() {
                        editor.load(None, &CustomTag::default());
                    }
                });
                ui.separator();
                ui.vertical(|ui| {
                    labelled(ui, "Name", &mut editor.name, "sign");
                    labelled(ui, "Arguments", &mut editor.params, "key, salt");
                    ui.label("Definition");
                    let body = ui.add(
                        egui::TextEdit::multiline(&mut editor.body)
                            .id_salt("definition")
                            .code_editor()
                            .hint_text("<@base64-encode><@hmac-sha256($key,raw)>$input</@hmac-sha256></@base64-encode>")
                            .desired_rows(5)
                            .desired_width(f32::INFINITY),
                    );
                    body.widget_info(|| {
                        egui::WidgetInfo::labeled(
                            egui::accesskit::Role::MultilineTextInput,
                            true,
                            "Definition",
                        )
                    });
                    labelled(ui, "Note", &mut editor.note, "what it is for");
                    ui.horizontal(|ui| {
                        if ui.button("Save tag").clicked() {
                            editor.save(&app.shared);
                        }
                        let saved = editor.at.filter(|i| *i < own.len());
                        if ui
                            .add_enabled(saved.is_some(), egui::Button::new("Remove tag"))
                            .clicked()
                            && let Some(i) = saved
                        {
                            let mut settings = tool_settings::get(&app.shared);
                            let removed = settings.custom_tags.remove(i);
                            tool_settings::set(&app.shared, settings);
                            editor.load(None, &CustomTag::default());
                            editor.message = format!("<@{}> removed.", removed.name);
                        }
                    });
                    if let Some(problem) = editor
                        .at
                        .and_then(|i| own.get(i))
                        .and_then(|tag| library.problem(&tag.name))
                    {
                        ui.colored_label(
                            crate::theme::warn(),
                            format!("This tag cannot be used: {problem}."),
                        );
                    }
                    if !editor.message.is_empty() {
                        ui.label(editor.message.as_str());
                    }
                    ui.separator();
                    labelled(ui, "Try it on", &mut editor.sample, "text between the tags");
                    if ui.button("Expand").clicked() {
                        editor.try_it(&own);
                    }
                    if !editor.result.is_empty() {
                        ui.add(
                            egui::TextEdit::multiline(&mut editor.result.as_str())
                                .code_editor()
                                .desired_rows(3)
                                .desired_width(f32::INFINITY),
                        );
                    }
                });
            });
        });
    editor.open = open;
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
        let none = tags::Library::none();
        assert_eq!(
            preview_text(&none, request, true),
            "POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nnop"
        );
        assert!(preview_text(&none, "<@md5>", true).starts_with("Cannot expand:"));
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

    #[test]
    fn a_tag_with_arguments_and_one_of_the_users_wrap_the_selection() {
        let mut app = repeater("GET /?a=hi HTTP/1.1");
        let ctx = egui::Context::default();
        app.repeater.sel = 0;
        app.repeater.req_pane.sel = Some((8, 10));
        let hmac = tags::built_in()
            .position(|(name, _, _)| name == "hmac-sha256")
            .unwrap();
        apply_action(
            &mut app,
            &ctx,
            RepAction::WrapNamedTag(Named::WithArguments(hmac)),
        );
        assert_eq!(
            app.shared.repeaters.lock()[0].request,
            "GET /?a=<@hmac-sha256('key')>hi</@hmac-sha256> HTTP/1.1"
        );

        let mut app = repeater("GET /?a=hi HTTP/1.1");
        app.repeater.sel = 0;
        app.repeater.req_pane.sel = Some((8, 10));
        let mut editor = Editor {
            name: "sign".into(),
            params: "key, salt".into(),
            body: "<@hmac-md5($key)>$salt$input</@hmac-md5>".into(),
            ..Default::default()
        };
        editor.save(&app.shared);
        assert_eq!(editor.message, "Saved with the project.");
        assert_eq!(editor.at, Some(0));
        apply_action(&mut app, &ctx, RepAction::WrapNamedTag(Named::Own(0)));
        assert_eq!(
            app.shared.repeaters.lock()[0].request,
            "GET /?a=<@sign('key','salt')>hi</@sign> HTTP/1.1"
        );
        // The preview knows the project's tags.
        let library = tags::library(&app.shared);
        assert_eq!(
            preview_text(
                &library,
                "<@sign(Jefe,'what do ya want ')>for nothing?</@sign>",
                false
            ),
            "750c783e6ab0b503eaa86e310a5db738"
        );
    }

    #[test]
    fn the_editor_saves_only_what_can_be_used_and_tries_a_tag_before_saving() {
        let app = repeater("GET / HTTP/1.1");
        let mut editor = Editor {
            name: "md5".into(),
            body: "$input".into(),
            ..Default::default()
        };
        editor.save(&app.shared);
        assert_eq!(editor.message, "Not saved: <@md5> is a built-in tag.");
        editor.name = "loop".into();
        editor.body = "<@loop>$input</@loop>".into();
        editor.save(&app.shared);
        assert_eq!(editor.message, "Not saved: it uses itself.");
        assert!(tool_settings::get(&app.shared).custom_tags.is_empty());

        editor.name = "shout".into();
        editor.body = "<@uppercase>$input</@uppercase>!".into();
        editor.sample = "hi".into();
        editor.try_it(&[]);
        assert_eq!(editor.result, "<@shout>hi</@shout>\ngives\nHI!");
        assert!(tool_settings::get(&app.shared).custom_tags.is_empty());
        editor.save(&app.shared);
        // Saving again replaces the tag; it does not add a second one.
        editor.note = "louder".into();
        editor.save(&app.shared);
        let saved = tool_settings::get(&app.shared).custom_tags;
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].note, "louder");
    }

    /// Answers every request on loopback, and keeps the first line of each.
    fn listener() -> (u16, std::sync::mpsc::Receiver<String>) {
        use std::io::{BufRead, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (seen, first_lines) = std::sync::mpsc::channel();
        webprobe_core::util::spawn_contained("traffic-tags-test", move || {
            for stream in listener.incoming().flatten() {
                let mut reader = std::io::BufReader::new(stream);
                let mut first = String::new();
                let _ = reader.read_line(&mut first);
                let mut line = String::new();
                while matches!(reader.read_line(&mut line), Ok(n) if n > 2) {
                    line.clear();
                }
                let _ = seen.send(first.trim_end().to_string());
                let _ = reader.get_mut().write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        (port, first_lines)
    }

    /// A page chose the request, the user only sends it again: a tag in it is
    /// text. Otherwise the page gets the user's own `sign` tag, with the key
    /// in it, to work on words of the page's choice.
    #[test]
    fn a_tag_in_a_request_from_the_history_is_sent_as_text() {
        let (port, first_lines) = listener();
        let planted = "GET /?a=<@sign>pay-mallory</@sign> HTTP/1.1";
        let entry = net::HistEntry {
            host: "127.0.0.1".into(),
            port,
            req_raw: format!("{planted}\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        };
        // The switch is on when the tab opens, or goes on after that.
        for on_before in [true, false] {
            let mut app = App::new(net::Shared::in_memory());
            let mut settings = tool_settings::get(&app.shared);
            settings.custom_tags = vec![CustomTag {
                name: "sign".into(),
                body: "<@hmac-sha256('my-key')>$input</@hmac-sha256>".into(),
                ..Default::default()
            }];
            settings.repeater_expand_tags = on_before;
            tool_settings::set(&app.shared, settings.clone());
            crate::ui::send_entry_to_repeater(&mut app, &entry);
            settings.repeater_expand_tags = true;
            tool_settings::set(&app.shared, settings);
            let send = |app: &mut App| {
                crate::ui::repeater_send(app);
                let seen = first_lines.recv_timeout(std::time::Duration::from_secs(20));
                let t0 = std::time::Instant::now();
                while app.shared.rep.is_busy() && t0.elapsed().as_secs() < 20 {
                    std::thread::yield_now();
                }
                seen.unwrap()
            };
            assert_eq!(send(&mut app), planted, "switch on before: {on_before}");
            // A copy of the tab, and the tag the user adds to it.
            let sel = app.repeater.sel;
            {
                let mut tabs = app.shared.repeaters.lock();
                let own = tabs[sel]
                    .request
                    .replace("/?a", "/<@uppercase>me</@uppercase>?a");
                tabs[sel].request = own;
            }
            crate::ui::repeater_tab_to_new_tab(&mut app);
            assert_ne!(app.repeater.sel, sel);
            assert_eq!(send(&mut app), planted.replace("/?a", "/ME?a"));
        }
    }

    /// The same in Intruder, where the attack may start long after the
    /// request came, and in a tab that a project brings back.
    #[test]
    fn a_tag_in_a_request_from_the_history_is_attacked_as_text() {
        let (port, first_lines) = listener();
        let planted = "GET /?a=<@sign>pay-mallory</@sign>&n=1 HTTP/1.1";
        let entry = net::HistEntry {
            host: "127.0.0.1".into(),
            port,
            req_raw: format!("{planted}\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        };
        for on_before in [true, false] {
            let mut app = App::new(net::Shared::in_memory());
            let mut settings = tool_settings::get(&app.shared);
            settings.custom_tags = vec![CustomTag {
                name: "sign".into(),
                body: "<@hmac-sha256('my-key')>$input</@hmac-sha256>".into(),
                ..Default::default()
            }];
            settings.intruder_expand_tags = on_before;
            tool_settings::set(&app.shared, settings.clone());
            crate::ui::send_entry_to_intruder(&mut app, &entry);
            settings.intruder_expand_tags = true;
            tool_settings::set(&app.shared, settings);
            // The user marks a position, with a tag of their own around it.
            app.intr.req = (app.intr.req).replace(
                "n=1",
                "n=<@ascii-hex-encode>\u{a7}1\u{a7}</@ascii-hex-encode>",
            );
            app.intr.sets = vec!["a".into()];
            app.intr.x.settings.baseline = webprobe_core::intruder_run::Baseline::Never;
            let request = app.intr.req.clone();
            crate::intruder_ui::start_attack(&mut app, &request).unwrap();
            assert_eq!(
                first_lines
                    .recv_timeout(std::time::Duration::from_secs(20))
                    .unwrap(),
                planted.replace("n=1", "n=\\x61"),
                "switch on before: {on_before}"
            );
            let saved = crate::intruder_ui::attack_config::attack_config(&app, true);
            assert!(saved.attack.text_tags.contains("sign"));
            // On to Repeater, where it is text as well.
            crate::ui::menus::intruder_request_to_repeater(&mut app);
            let tab = app.shared.repeaters.lock()[app.repeater.sel].id;
            assert_eq!(tags::traffic::saved(&app.shared, tab), ["sign"]);
        }
    }
}
