//! Clipboard history (#2102, Burp 2026.12.1): Ctrl+Shift+V in a text that can
//! be edited lists what was copied in WebProbe, the newest first. Typing
//! filters the list and Enter pastes.
//!
//! The list is kept in memory only. It is not saved, logged or given to the
//! agent's tools, and it is emptied when another project is opened.
//!
//! The text field keeps the focus while the list is open, and the list reads
//! the keys itself: a field that is done when it loses the focus stays as it
//! is, and its selection is still there for the paste.

use crate::sync::Mutex;
use crate::{App, feedback, theme};
use eframe::egui::{self, Event, Key, Modifiers, RichText};
use std::collections::VecDeque;
use std::sync::Arc;

/// Copies kept; the oldest go first.
const MAX_COPIES: usize = 100;

/// Bytes of all copies together. One that is larger by itself is not kept.
const MAX_BYTES: usize = 8 * 1024 * 1024;

/// How high the list may be.
const LIST_HEIGHT: f32 = 420.0;

/// Characters of a copy that are shown.
const MAX_CHARS: usize = 100;

/// What the window reports at the end of each frame.
#[derive(Default)]
struct Seen {
    /// The newest first.
    copies: VecDeque<Arc<str>>,
    /// The text field with the focus, when its text can be changed.
    editing: Option<egui::Id>,
}

impl Seen {
    fn copied(&mut self, text: &str) {
        if text.is_empty() || text.len() > MAX_BYTES {
            return;
        }
        // Copied again: it is the newest now.
        let text = match self.copies.iter().position(|c| **c == *text) {
            Some(at) => self.copies.remove(at).unwrap_or_else(|| text.into()),
            None => text.into(),
        };
        self.copies.push_front(text);
        let mut bytes = 0;
        let fits = self.copies.iter().take(MAX_COPIES).take_while(|c| {
            bytes += c.len();
            bytes <= MAX_BYTES
        });
        let kept = fits.count();
        self.copies.truncate(kept);
    }
}

/// Sees what is handed to the clipboard, wherever in the window the copy was
/// made: also the text of a label, which egui copies after the last widget.
struct Recorder(Arc<Mutex<Seen>>);

impl egui::Plugin for Recorder {
    fn debug_name(&self) -> &'static str {
        "clipboard_history"
    }

    fn output_hook(&mut self, ctx: &egui::Context, output: &mut egui::FullOutput) {
        let focused = ctx.memory(|m| m.focused());
        let mut seen = self.0.lock();
        // Only a field that can be edited asks for an input method. One that
        // is scrolled out of view does not, and is still the same field.
        if output.platform_output.ime.is_some() {
            seen.editing = focused;
        } else if focused != seen.editing {
            seen.editing = None;
        }
        for command in &output.platform_output.commands {
            if let egui::OutputCommand::CopyText(text) = command {
                seen.copied(text);
            }
        }
    }
}

struct Row {
    copy: Arc<str>,
    /// Its first line, or the one with the text that is looked for.
    line: String,
    lines: usize,
}

/// The open list.
struct List {
    /// The field the copy goes into.
    field: egui::Id,
    query: String,
    rows: Vec<Row>,
    sel: usize,
}

#[derive(Default)]
pub struct ClipboardHistory {
    seen: Arc<Mutex<Seen>>,
    list: Option<List>,
    /// What egui did with the focus before the list held it.
    focus_rule: Option<egui::SurrenderFocusOn>,
}

impl ClipboardHistory {
    /// Forgets every copy: they are of the project that is being closed.
    pub fn clear(&mut self) {
        self.seen.lock().copies.clear();
        self.list = None;
    }

    pub fn is_open(&self) -> bool {
        self.list.is_some()
    }

    /// Takes copies out while the list is open: `copy`, or every one.
    fn forget(&mut self, copy: Option<&Arc<str>>) {
        let kept = |c: &Arc<str>| copy.is_some_and(|gone| !Arc::ptr_eq(c, gone));
        self.seen.lock().copies.retain(kept);
        if let Some(mut list) = self.list.take() {
            list.rows = self.rows(&list.query);
            list.sel = list.sel.min(list.rows.len().saturating_sub(1));
            self.list = Some(list);
        }
    }

    fn rows(&self, query: &str) -> Vec<Row> {
        let query = query.trim().to_lowercase();
        let seen = self.seen.lock();
        let found = seen.copies.iter().filter_map(|copy| {
            let line = if query.is_empty() {
                copy.lines().find(|line| !line.trim().is_empty())
            } else {
                let has = |line: &&str| line.to_lowercase().contains(&query);
                Some(copy.lines().find(has)?)
            };
            Some(Row {
                copy: copy.clone(),
                line: shown(line.unwrap_or_default(), &query),
                lines: copy.lines().count(),
            })
        });
        found.collect()
    }
}

/// The part of a line that is shown: its start, or from a little before
/// `query` when that is further along.
fn shown(line: &str, query: &str) -> String {
    let line = line.trim();
    let at = line.to_lowercase().find(query).unwrap_or(0);
    // The place is of the text in lower case, which can have more bytes and
    // more characters.
    let mut lower = 0;
    let ends = line.chars().map(|c| {
        lower += c.to_lowercase().map(char::len_utf8).sum::<usize>();
        lower
    });
    let before = ends.take_while(|end| *end <= at).count();
    let skip = if before + query.chars().count() > MAX_CHARS {
        before.saturating_sub(20)
    } else {
        0
    };
    let mut text = String::new();
    if skip > 0 {
        text.push('…');
    }
    let mut rest = line.chars().skip(skip);
    let part = rest.by_ref().take(MAX_CHARS);
    text.extend(part.map(|c| if c.is_control() { ' ' } else { c }));
    if rest.next().is_some() {
        text.push('…');
    }
    text
}

/// Opens the list for the text field with the focus.
pub fn open(app: &mut App) {
    let history = &mut app.shell.clipboard;
    let Some(field) = history.seen.lock().editing else {
        feedback::toast(
            feedback::Level::Info,
            "Click into a text that can be edited first, then paste from the clipboard history",
        );
        return;
    };
    history.list = Some(List {
        field,
        query: String::new(),
        rows: history.rows(""),
        sel: 0,
    });
}

/// What a frame's keys did to the list.
enum Done {
    Open,
    Close,
    Paste(Arc<str>),
}

/// Takes every key and text of this frame, so none reaches the text field.
fn read_keys(history: &mut ClipboardHistory, ctx: &egui::Context) -> (Done, bool) {
    let mut typed = Vec::new();
    ctx.input_mut(|i| {
        i.events.retain(|event| {
            let keys = matches!(
                event,
                Event::Key { .. }
                    | Event::Text(_)
                    | Event::Paste(_)
                    | Event::PasteImage(_)
                    | Event::Copy
                    | Event::Cut
                    | Event::Ime(_)
            );
            if keys {
                typed.push(event.clone());
            }
            !keys
        });
    });
    let mut moved = false;
    for event in typed {
        let Some(list) = &mut history.list else {
            break;
        };
        let mut query = list.query.clone();
        match event {
            Event::Text(text) | Event::Paste(text) | Event::Ime(egui::ImeEvent::Commit(text)) => {
                query.extend(text.chars().filter(|c| !c.is_control()));
            }
            Event::Key {
                key,
                pressed: true,
                modifiers,
                ..
            } => match key {
                Key::Escape => return (Done::Close, moved),
                Key::Enter if modifiers == Modifiers::NONE => {
                    if let Some(row) = list.rows.get(list.sel) {
                        return (Done::Paste(row.copy.clone()), moved);
                    }
                }
                Key::Delete => {
                    if let Some(copy) = list.rows.get(list.sel).map(|row| row.copy.clone()) {
                        history.forget(Some(&copy));
                        moved = true;
                    }
                    continue;
                }
                Key::ArrowDown if list.sel + 1 < list.rows.len() => {
                    list.sel += 1;
                    moved = true;
                }
                Key::ArrowUp => {
                    list.sel = list.sel.saturating_sub(1);
                    moved = true;
                }
                Key::Backspace if modifiers.command => query.clear(),
                Key::Backspace => {
                    query.pop();
                }
                _ => {}
            },
            _ => {}
        }
        if query != list.query {
            let rows = history.rows(&query);
            if let Some(list) = &mut history.list {
                (list.query, list.rows, list.sel) = (query, rows, 0);
                moved = true;
            }
        }
    }
    (Done::Open, moved)
}

/// Draws the list when it is open. Called before anything that has a text
/// field, which then finds the paste in this frame's input.
pub fn window(app: &mut App, ctx: &egui::Context) {
    let history = &mut app.shell.clipboard;
    if ctx.with_plugin(|_: &mut Recorder| ()).is_none() {
        ctx.add_plugin(Recorder(history.seen.clone()));
    }
    if let Some(rule) = history.focus_rule.take() {
        ctx.options_mut(|o| o.input_options.surrender_focus_on = rule);
    }
    // Something else was opened over it, or the field is gone.
    let elsewhere = app.shell.palette.open || app.shell.quick_search.is_open();
    let field = history.list.as_ref().map(|list| list.field);
    let Some(field) = field.filter(|id| !elsewhere && ctx.read_response(*id).is_some()) else {
        history.list = None;
        return;
    };
    // It is drawn over every window: Escape closes it, not them.
    crate::dialog::claim_keys(ctx);
    let (mut done, moved) = read_keys(history, ctx);
    let Some(list) = &history.list else {
        return;
    };
    let mut clear = false;
    let area = egui::Area::new(egui::Id::unique("clipboard_history"))
        .anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, 40.0))
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            let frame = egui::Frame::popup(ui.style())
                .fill(theme::chrome())
                .stroke(egui::Stroke::new(1.0, theme::line_strong()));
            frame.show(ui, |ui| {
                ui.set_width(640.0);
                let faint = |text: String| RichText::new(text).size(12.0).color(theme::ink_faint());
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Clipboard history").color(theme::ink()));
                    if list.query.is_empty() {
                        let how = "Type to filter. Enter pastes, Delete takes one out.";
                        ui.label(faint(how.into()));
                    } else {
                        ui.label(RichText::new(format!("{}|", list.query)).color(theme::ink()));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let tip = "Forget every copy, also those the filter hides. \
                                   The system's clipboard stays as it is.";
                        clear = ui.button("Clear").on_hover_text(tip).clicked();
                    });
                });
                ui.add_space(theme::SPACE_XS);
                if list.rows.is_empty() {
                    ui.label(faint(if list.query.is_empty() {
                        "No copies made in WebProbe".into()
                    } else {
                        "Nothing found".into()
                    }));
                }
                egui::ScrollArea::vertical()
                    .max_height(LIST_HEIGHT)
                    .min_scrolled_height(LIST_HEIGHT)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for (n, row) in list.rows.iter().enumerate() {
                            let selected = n == list.sel;
                            let ink = if selected {
                                theme::ink()
                            } else {
                                theme::ink_dim()
                            };
                            let mut job = egui::text::LayoutJob::default();
                            job.append(
                                &row.line,
                                0.0,
                                egui::TextFormat::simple(egui::FontId::monospace(12.5), ink),
                            );
                            if row.lines > 1 {
                                let font = egui::FontId::proportional(12.0);
                                let lines = format!("   {} lines", row.lines);
                                job.append(
                                    &lines,
                                    0.0,
                                    egui::TextFormat::simple(font, theme::ink_faint()),
                                );
                            }
                            let shown = ui.selectable_label(selected, job);
                            if selected && moved {
                                shown.scroll_to_me(None);
                            }
                            if shown.clicked() {
                                done = Done::Paste(row.copy.clone());
                            }
                        }
                    });
            });
        });
    let outside = ctx.input(|i| {
        let at = i.pointer.interact_pos();
        i.pointer.any_pressed() && at.is_some_and(|at| !area.response.rect.contains(at))
    });
    if outside && matches!(done, Done::Open) {
        // The click is for what it hit.
        history.list = None;
        return;
    }
    // Escape, Tab and a click on a row would each take the focus from the
    // field, which has not been drawn yet.
    ctx.memory_mut(|m| {
        m.request_focus(field);
        m.move_focus(egui::FocusDirection::None);
    });
    ctx.options_mut(|o| {
        let rule = &mut o.input_options.surrender_focus_on;
        history.focus_rule = Some(std::mem::replace(rule, egui::SurrenderFocusOn::Never));
    });
    match done {
        Done::Open if clear => history.forget(None),
        Done::Open => {}
        Done::Close => history.list = None,
        Done::Paste(copy) => {
            history.list = None;
            // As a paste from the system's clipboard arrives.
            let text = copy.replace("\r\n", "\n");
            ctx.input_mut(|i| i.events.push(Event::Paste(text)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{msgpane, net, shortcuts};

    /// The whole window with the shortcuts, and over it a message editor, a
    /// field of one line, a text that cannot be changed and a label.
    struct Page {
        app: App,
        ctx: egui::Context,
        message: String,
        pane: msgpane::PaneState,
        name: String,
        /// How often the field of one line lost the focus.
        left: usize,
        /// What the label copies when it is told to.
        copy: Option<&'static str>,
        /// Text on the screen in the last frame, and where.
        texts: Vec<(String, egui::Rect)>,
    }

    fn name_id() -> egui::Id {
        egui::Id::unique("history_test_name")
    }

    fn fixed_id() -> egui::Id {
        egui::Id::unique("history_test_fixed")
    }

    fn key(key: Key, modifiers: Modifiers) -> Event {
        Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    fn list_key() -> Event {
        key(Key::V, Modifiers::COMMAND | Modifiers::SHIFT)
    }

    impl Page {
        fn new() -> Self {
            let mut app = App::new(net::Shared::in_memory());
            app.shell.shortcuts = shortcuts::Shortcuts::with_defaults();
            let mut page = Page {
                app,
                ctx: egui::Context::default(),
                message: String::new(),
                pane: msgpane::PaneState {
                    view: 1,
                    crlf_paste: true,
                    ..Default::default()
                },
                name: "tab".into(),
                left: 0,
                copy: None,
                texts: Vec::new(),
            };
            page.frame(vec![]);
            page
        }

        fn frame(&mut self, events: Vec<Event>) {
            let size = egui::vec2(1440.0, 900.0);
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                events,
                ..Default::default()
            };
            let copy = self.copy.take();
            let out = self.ctx.clone().run_ui(raw, |ui| {
                crate::ui::show(&mut self.app, ui);
                egui::Area::new(egui::Id::unique("history_test"))
                    .fixed_pos(egui::pos2(100.0, 520.0))
                    .show(ui.ctx(), |ui| {
                        ui.set_width(600.0);
                        let one = egui::TextEdit::singleline(&mut self.name).id(name_id());
                        self.left += usize::from(ui.add(one).lost_focus());
                        let mut fixed = "fixed";
                        ui.add(egui::TextEdit::singleline(&mut fixed).id(fixed_id()));
                        let (text, pane) = (&mut self.message, &mut self.pane);
                        msgpane::editable_pane(ui, "history", "Request", text, pane, 250.0);
                    });
                if let Some(text) = copy {
                    ui.ctx().copy_text(text.into());
                }
            });
            self.texts = (out.shapes.iter())
                .filter_map(|cs| match &cs.shape {
                    egui::epaint::Shape::Text(t) => Some((
                        t.galley.text().to_string(),
                        egui::Rect::from_min_size(t.pos, t.galley.size()),
                    )),
                    _ => None,
                })
                .collect();
            out.drop_without_applying_deltas();
        }

        fn copies(&mut self, texts: &[&'static str]) {
            for text in texts {
                self.copy = Some(text);
                self.frame(vec![]);
            }
        }

        fn focus(&mut self, id: egui::Id) {
            self.ctx.memory_mut(|m| m.request_focus(id));
            self.frame(vec![]);
        }

        fn click(&mut self, pos: egui::Pos2) {
            let button = |pressed| Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            };
            self.frame(vec![Event::PointerMoved(pos)]);
            self.frame(vec![button(true)]);
            self.frame(vec![button(false)]);
        }

        fn kept(&self) -> Vec<String> {
            let seen = self.app.shell.clipboard.seen.lock();
            seen.copies.iter().map(|c| c.to_string()).collect()
        }

        fn is_open(&self) -> bool {
            self.app.shell.clipboard.is_open()
        }
    }

    /// The newest is first; typing goes to the list and not into the field,
    /// which keeps the focus and what was selected in it.
    #[test]
    fn typing_filters_and_enter_pastes_over_the_selection() {
        let mut page = Page::new();
        page.copies(&["first token", "second", "third Token\r\nmore", "second"]);
        assert_eq!(
            page.kept(),
            ["second", "third Token\r\nmore", "first token"]
        );
        page.focus(name_id());
        page.frame(vec![key(Key::A, Modifiers::COMMAND)]);
        page.frame(vec![list_key()]);
        assert!(page.is_open());
        page.frame(vec![Event::Text("tokenx".into())]);
        page.frame(vec![key(Key::Backspace, Modifiers::NONE)]);
        let list = page.app.shell.clipboard.list.as_ref().unwrap();
        assert_eq!(list.query, "token");
        let lines: Vec<&str> = list.rows.iter().map(|r| r.line.as_str()).collect();
        assert_eq!(lines, ["third Token", "first token"]);
        assert_eq!(page.name, "tab");
        // A key of the field, of the focus and of the application.
        for other in [
            key(Key::Delete, Modifiers::NONE),
            key(Key::Tab, Modifiers::NONE),
            key(Key::K, Modifiers::COMMAND),
        ] {
            page.frame(vec![other]);
        }
        assert!(page.is_open() && !page.app.shell.quick_search.is_open());
        page.frame(vec![key(Key::ArrowDown, Modifiers::NONE)]);
        assert_eq!((page.name.as_str(), page.left), ("tab", 0));
        page.frame(vec![key(Key::Enter, Modifiers::NONE)]);
        assert_eq!(page.name, "first token");
        assert!(!page.is_open());
        page.frame(vec![Event::Text("!".into())]);
        assert_eq!((page.name.as_str(), page.left), ("first token!", 0));
    }

    /// A click on a row pastes too, and Escape changes nothing: the field has
    /// the focus after both. A click elsewhere is an ordinary one.
    #[test]
    fn a_click_pastes_and_escape_leaves_the_field_as_it_was() {
        let mut page = Page::new();
        page.copies(&["old", "new"]);
        page.focus(name_id());
        page.frame(vec![key(Key::A, Modifiers::COMMAND)]);
        page.frame(vec![list_key()]);
        page.frame(vec![key(Key::Escape, Modifiers::NONE)]);
        assert!(!page.is_open());
        page.frame(vec![]);
        assert_eq!((page.name.as_str(), page.left), ("tab", 0));
        assert!(page.ctx.memory(|m| m.has_focus(name_id())));
        page.frame(vec![list_key()]);
        page.frame(vec![]);
        let row = page.texts.iter().find(|(text, _)| text == "old").unwrap().1;
        page.click(row.center());
        assert_eq!((page.name.as_str(), page.left), ("old", 0));
        assert!(!page.is_open() && page.ctx.memory(|m| m.has_focus(name_id())));
        page.frame(vec![list_key()]);
        page.click(egui::pos2(1200.0, 700.0));
        assert!(!page.is_open());
        assert_eq!((page.name.as_str(), page.left), ("old", 1));
    }

    /// A secret that was copied can be taken out: one with Delete, all with
    /// "Clear". The field is left alone.
    #[test]
    fn copies_can_be_taken_out() {
        let mut page = Page::new();
        page.copies(&["one", "two", "three"]);
        page.focus(name_id());
        page.frame(vec![list_key()]);
        page.frame(vec![key(Key::ArrowDown, Modifiers::NONE)]);
        page.frame(vec![key(Key::Delete, Modifiers::NONE)]);
        assert_eq!(page.kept(), ["three", "one"]);
        page.frame(vec![key(Key::Delete, Modifiers::NONE)]);
        page.frame(vec![Event::Text("x".into())]);
        page.frame(vec![key(Key::Delete, Modifiers::NONE)]);
        assert_eq!(page.kept(), ["three"], "nothing is chosen");
        let clear = page.texts.iter().find(|(text, _)| text == "Clear");
        page.click(clear.unwrap().1.center());
        assert!(page.kept().is_empty() && page.is_open());
        page.frame(vec![key(Key::Enter, Modifiers::NONE)]);
        page.frame(vec![key(Key::Escape, Modifiers::NONE)]);
        page.frame(vec![Event::Text("!".into())]);
        assert!(page.name.contains("tab") && page.name.contains('!'));
        assert_eq!(page.left, 0);
    }

    /// A message keeps its line breaks, as with a paste from the system.
    #[test]
    fn a_message_editor_gets_its_line_breaks() {
        let mut page = Page::new();
        page.message = "GET / HTTP/1.1\r\nHost: a\r\n\r\n".into();
        page.copies(&["X-A: 1\r\nX-B: 2\r\n"]);
        page.click(egui::pos2(400.0, 640.0));
        // The start of the second line.
        page.frame(vec![key(Key::Home, Modifiers::COMMAND)]);
        page.frame(vec![key(Key::ArrowDown, Modifiers::NONE)]);
        page.frame(vec![list_key()]);
        assert!(page.is_open());
        page.frame(vec![key(Key::Enter, Modifiers::NONE)]);
        assert_eq!(
            page.message,
            "GET / HTTP/1.1\r\nX-A: 1\r\nX-B: 2\r\nHost: a\r\n\r\n"
        );
    }

    /// Only a text that can be edited has the list.
    #[test]
    fn it_opens_only_where_a_paste_goes() {
        let mut page = Page::new();
        page.copies(&["text"]);
        page.frame(vec![list_key()]);
        assert!(!page.is_open(), "nothing has the focus");
        page.focus(name_id());
        page.focus(fixed_id());
        page.frame(vec![list_key()]);
        assert!(!page.is_open(), "the text cannot be changed");
        page.focus(name_id());
        page.frame(vec![list_key()]);
        assert!(page.is_open());
    }

    /// Another project starts with an empty list; imported settings are not
    /// another project.
    #[test]
    fn the_list_goes_with_the_project() {
        let mut page = Page::new();
        page.copies(&["secret"]);
        let data = webprobe_core::project::ProjectData::new_project();
        crate::project_io::apply_project(&mut page.app, &data, false);
        assert_eq!(page.kept(), ["secret"]);
        let saved = crate::project_io::project_snapshot(&mut page.app);
        assert!(!serde_json::to_string(&saved).unwrap().contains("secret"));
        crate::project_io::apply_project(&mut page.app, &data, true);
        page.frame(vec![]);
        assert!(page.kept().is_empty());
    }

    #[test]
    fn the_list_has_a_limit() {
        let mut seen = Seen::default();
        for n in 0..=MAX_COPIES {
            seen.copied(&n.to_string());
        }
        seen.copied("");
        assert_eq!(seen.copies.len(), MAX_COPIES);
        assert_eq!(&**seen.copies.back().unwrap(), "1");
        seen.copied(&"a".repeat(MAX_BYTES + 1));
        assert_eq!(seen.copies.len(), MAX_COPIES);
        seen.copied(&"b".repeat(MAX_BYTES - 1));
        assert_eq!(seen.copies.len(), 1, "the large one and nothing before it");
        seen.copied("c");
        seen.copied("d");
        let sizes: Vec<usize> = seen.copies.iter().map(|c| c.len()).collect();
        assert_eq!(sizes, [1, 1]);
    }

    #[test]
    fn a_long_line_is_shown_where_the_text_is() {
        let line = format!("{}needle{}", "é".repeat(300), "z".repeat(300));
        let part = shown(&line, "needle");
        assert!(part.starts_with('…') && part.ends_with('…'));
        assert!(part.contains("needle"));
        assert_eq!(part.chars().count(), MAX_CHARS + 2);
        assert_eq!(shown("  a\tb ", ""), "a b");
        // One character that is two in lower case.
        let line = format!("{}needle", "İ".repeat(200));
        assert!(shown(&line, "needle").ends_with("İneedle"));
    }
}
