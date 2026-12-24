//! Settings that are typed: a value keeps its text while that still means the
//! same, and is put in force when its field is left, not at every key.

use std::any::Any;
use std::sync::Arc;

use eframe::egui::{Context, Event, Id, Key, Rect, Response, Ui};

use crate::sync::Mutex;

/// A value edited as text. What is typed is kept as it is while it still
/// reads as the value, so a separator or a dot is not eaten while the next
/// part is typed. `read` gives None for text that means nothing yet.
pub(crate) fn typed<T: PartialEq>(
    ui: &mut Ui,
    id: Id,
    value: &mut T,
    show: impl FnOnce(&T) -> String,
    read: impl Fn(&str) -> Option<T>,
    field: impl FnOnce(&mut Ui, &mut String) -> Response,
) -> Response {
    let mut text = ui
        .data(|d| d.get_temp::<String>(id))
        .filter(|t| read(t).as_ref() == Some(&*value))
        .unwrap_or_else(|| show(value));
    let response = field(ui, &mut text);
    if response.changed()
        && let Some(now) = read(&text)
    {
        *value = now;
        ui.data_mut(|d| d.insert_temp(id, text));
    }
    response
}

/// What was typed and is not in force yet.
struct Waiting {
    id: Id,
    /// The frame that showed it last.
    shown: u64,
    /// (the edited copy, the setting it was made from)
    copies: Box<dyn Any + Send>,
    put: Box<dyn FnOnce() + Send>,
}

#[derive(Default)]
struct Drafts {
    frame: u64,
    waiting: Vec<Waiting>,
}

fn drafts(ctx: &Context) -> Arc<Mutex<Drafts>> {
    ctx.data_mut(|d| {
        d.get_temp_mut_or_default::<Arc<Mutex<Drafts>>>(Id::unique("settled_drafts"))
            .clone()
    })
}

/// Show `fields` on a copy of the setting `saved` and hand the copy to
/// `apply` once it differs and no text field among them has the focus: a
/// tick or a button counts at once, typed text on Enter or when the field is
/// left. A setting that changes elsewhere in the meantime wins.
///
/// [`settle`] puts in force what is left by going to another page.
pub(crate) fn settled<T>(
    ui: &mut Ui,
    name: &str,
    saved: &T,
    fields: impl FnOnce(&mut Ui, &mut T),
    apply: impl FnOnce(T) + Send + 'static,
) where
    T: Clone + PartialEq + Send + 'static,
{
    let id = Id::unique(("settled", name));
    let store = drafts(ui.ctx());
    let kept = {
        let mut store = store.lock();
        let at = store.waiting.iter().position(|w| w.id == id);
        at.map(|at| store.waiting.swap_remove(at))
    };
    let mut copy = kept
        .and_then(|w| w.copies.downcast::<(T, T)>().ok())
        .filter(|kept| kept.1 == *saved)
        .map_or_else(|| saved.clone(), |kept| kept.0);
    let area = ui.scope(|ui| fields(ui, &mut copy)).response.rect;
    if copy == *saved {
        return;
    }
    if !typing_in(ui.ctx(), area) {
        apply(copy);
        return;
    }
    let mut store = store.lock();
    let shown = store.frame;
    store.waiting.push(Waiting {
        id,
        shown,
        copies: Box::new((copy.clone(), saved.clone())),
        put: Box::new(move || apply(copy)),
    });
    // There is a next frame, also when the page is gone in it.
    ui.ctx()
        .request_repaint_after(std::time::Duration::from_millis(250));
}

/// Whether the text field with the focus is in `area`.
fn typing_in(ctx: &Context, area: Rect) -> bool {
    ctx.text_edit_focused()
        && ctx
            .memory(|m| m.focused())
            .and_then(|id| ctx.read_response(id))
            .is_some_and(|field| area.intersects(field.rect))
}

/// Whether this frame's input ends the typing, wherever the focus is: a
/// click, a shortcut such as Save, or the window closing.
pub(crate) fn typing_ends(ctx: &Context) -> bool {
    /// With Ctrl or Cmd these edit the text.
    const EDITING: [Key; 14] = [
        Key::A,
        Key::C,
        Key::V,
        Key::X,
        Key::Y,
        Key::Z,
        Key::ArrowLeft,
        Key::ArrowRight,
        Key::ArrowUp,
        Key::ArrowDown,
        Key::Home,
        Key::End,
        Key::Backspace,
        Key::Delete,
    ];
    ctx.input(|i| {
        i.pointer.any_click()
            || i.viewport().close_requested()
            || i.events.iter().any(|e| {
                matches!(e, Event::Key { key, pressed: true, modifiers, .. }
                    if modifiers.command && !EDITING.contains(key))
            })
    })
}

/// At the start of each frame: put in force what [`settled`] holds back when
/// the typing ends in this frame, or when its page was left in the last one.
/// Before anything is drawn, so a click on "Run" finds what was just typed.
pub(crate) fn settle(ctx: &Context) {
    let store = drafts(ctx);
    let ends = typing_ends(ctx);
    let ready: Vec<Waiting> = {
        let mut store = store.lock();
        store.frame += 1;
        let frame = store.frame;
        store
            .waiting
            .extract_if(.., |w| ends || w.shown + 1 < frame)
            .collect()
    };
    for waiting in ready {
        (waiting.put)();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui;

    /// A setting, a page with one text field and one tick box for it, and a
    /// second page.
    struct Page {
        ctx: Context,
        saved: Arc<Mutex<(String, bool)>>,
        /// How often the setting was put in force.
        applied: Arc<Mutex<usize>>,
        shown: bool,
        at: Rect,
    }

    impl Page {
        fn new() -> Self {
            let mut page = Page {
                ctx: Context::default(),
                saved: Default::default(),
                applied: Default::default(),
                shown: true,
                at: Rect::NOTHING,
            };
            page.frame(vec![]);
            page
        }

        fn frame(&mut self, events: Vec<Event>) {
            let raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(400.0, 200.0),
                )),
                events,
                ..Default::default()
            };
            let (saved, applied) = (self.saved.clone(), self.applied.clone());
            let (shown, mut at) = (self.shown, self.at);
            settle(&self.ctx);
            self.ctx
                .run_ui(raw, |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        if !shown {
                            return;
                        }
                        let now = saved.lock().clone();
                        let (saved, applied) = (saved.clone(), applied.clone());
                        let fields = |ui: &mut Ui, v: &mut (String, bool)| {
                            at = ui.text_edit_singleline(&mut v.0).rect;
                            ui.checkbox(&mut v.1, "on");
                        };
                        settled(ui, "test", &now, fields, move |v| {
                            *saved.lock() = v;
                            *applied.lock() += 1;
                        });
                    });
                })
                .drop_without_applying_deltas();
            self.at = at;
        }

        fn click(&mut self, at: egui::Pos2) {
            let press = |pressed| Event::PointerButton {
                pos: at,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            };
            self.frame(vec![Event::PointerMoved(at)]);
            self.frame(vec![press(true)]);
            self.frame(vec![press(false)]);
        }

        fn type_in(&mut self, text: &str) {
            self.click(self.at.center());
            for c in text.chars() {
                self.frame(vec![Event::Text(c.to_string())]);
            }
        }

        fn key(&mut self, key: Key) {
            self.frame(vec![Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Default::default(),
            }]);
        }
    }

    /// #1873: nothing is in force while it is typed; Enter applies it, once.
    #[test]
    fn typed_text_is_in_force_on_enter() {
        let mut page = Page::new();
        page.type_in("proxy.test");
        assert_eq!(*page.saved.lock(), (String::new(), false));
        page.key(Key::Enter);
        page.frame(vec![]);
        assert_eq!(page.saved.lock().0, "proxy.test");
        assert_eq!(*page.applied.lock(), 1);
    }

    /// Going to another page puts in force what was typed.
    #[test]
    fn typed_text_is_in_force_when_its_page_is_left() {
        let mut page = Page::new();
        page.type_in("abc");
        page.shown = false;
        page.frame(vec![]);
        page.frame(vec![]);
        assert_eq!(page.saved.lock().0, "abc");
        assert_eq!(*page.applied.lock(), 1);
    }

    /// A setting changed elsewhere while its field is typed in wins.
    #[test]
    fn a_change_from_elsewhere_wins() {
        let mut page = Page::new();
        page.type_in("abc");
        page.saved.lock().0 = "other".into();
        page.frame(vec![]);
        page.key(Key::Enter);
        page.frame(vec![]);
        assert_eq!(page.saved.lock().0, "other");
    }

    /// #1872: a separator stays while the next entry is typed, and a list
    /// that changes elsewhere is shown as it is.
    #[test]
    fn a_typed_list_keeps_its_separator() {
        let ctx = Context::default();
        let id = Id::unique("typed_test");
        let mut list = vec!["a".to_string()];
        let read = |t: &str| {
            let names = t.split(',').map(str::trim).filter(|n| !n.is_empty());
            Some(names.map(str::to_string).collect::<Vec<_>>())
        };
        let mut shown = String::new();
        let frame = |list: &mut Vec<String>, typed: Option<&str>, shown: &mut String| {
            ctx.run_ui(Default::default(), |ui| {
                typed_in(ui, id, list, &read, typed, shown);
            })
            .drop_without_applying_deltas();
        };
        frame(&mut list, Some("a,"), &mut shown);
        assert_eq!(list, ["a"]);
        frame(&mut list, None, &mut shown);
        assert_eq!(shown, "a,", "the comma is still there");
        frame(&mut list, Some("a, b"), &mut shown);
        assert_eq!(list, ["a", "b"]);
        list = vec!["c".into()];
        frame(&mut list, None, &mut shown);
        assert_eq!(shown, "c");
    }

    /// One frame of [`typed`] whose field is given the text `put`.
    fn typed_in(
        ui: &mut Ui,
        id: Id,
        list: &mut Vec<String>,
        read: &impl Fn(&str) -> Option<Vec<String>>,
        put: Option<&str>,
        shown: &mut String,
    ) {
        typed(
            ui,
            id,
            list,
            |l| l.join(", "),
            read,
            |ui, text| {
                *shown = text.clone();
                let mut response = ui.text_edit_singleline(text);
                if let Some(put) = put {
                    *text = put.into();
                    response.mark_changed();
                }
                response
            },
        );
    }
}
