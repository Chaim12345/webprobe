//! The one way to open a window (#1698): every dialog and floating panel is
//! built here, so they all answer the keyboard the same way.
//!
//! - A dialog ([`window`] + [`WindowExt::show_dialog`]) has no collapse
//!   triangle, closes on Escape and can run a default action on Enter
//!   ([`WindowExt::show_dialog_enter`]).
//! - A window that must be answered ([`WindowExt::show_required`]) has no
//!   close button and ignores Escape.
//! - A floating panel ([`panel`] + [`WindowExt::show_panel`]) is a tool
//!   window the user keeps beside the work (Event log, Search, an attack's
//!   results): it keeps the triangle, and closes on Escape like a dialog.
//!
//! The keys follow three rules:
//!
//! - Only the topmost open window reacts, so one Escape closes one window.
//! - Escape is left alone while something else wants it: a focused text
//!   field, an open combo box, menu or popup, the command palette, the
//!   hotkey-capture field (which takes the key before the window sees it).
//! - Enter runs the default action only while no widget has the keyboard:
//!   a multi-line text edit keeps its new line and a focused button its
//!   click. A single-line field gives the focus up on Enter, so Enter typed
//!   there still reaches the default action.
//!
//! A window whose contents are taller than the screen scrolls them (#2170),
//! so its buttons can always be reached. One with contents that can grow
//! keeps its buttons in view with [`WindowExt::show_dialog_buttons`], and a
//! field for a list of any length is a [`long_text`].
//!
//! ```ignore
//! let mut open = true;
//! let (_, enter) = dialog::window("Rename")
//!     .resizable(false)
//!     .show_dialog_enter(ctx, &mut open, |ui| { /* fields, buttons */ });
//! if enter { /* the default button's action */ }
//! if !open { /* closed: Escape or the close button */ }
//! ```
//!
//! Which windows are open is kept in egui's memory, so a caller holds no
//! state for this.

use eframe::egui;

/// A dialog: a window without the collapse triangle. Finish it with
/// [`WindowExt::show_dialog`], which adds the close button and the keys.
pub fn window<'a>(title: impl Into<egui::WidgetText>) -> egui::Window<'a> {
    egui::Window::new(title).collapsible(false)
}

/// A floating panel: a tool window that stays open beside the work, so it
/// keeps egui's collapse triangle. Finish it with [`WindowExt::show_panel`].
pub fn panel<'a>(title: impl Into<egui::WidgetText>) -> egui::Window<'a> {
    egui::Window::new(title)
}

/// What a window's body returned, as `egui::Window::show` gives it.
pub type Shown<R> = Option<egui::InnerResponse<Option<R>>>;

/// How every window of the app is shown.
pub trait WindowExt {
    /// Show a dialog while `open` is true. Escape and the close button set
    /// `open` to false; the caller reads it after the call.
    fn show_dialog<R>(
        self,
        ctx: &egui::Context,
        open: &mut bool,
        body: impl FnOnce(&mut egui::Ui) -> R,
    ) -> Shown<R>;

    /// [`WindowExt::show_dialog`] with `buttons` below `body`, always in view:
    /// only the body scrolls. Both work on `state`.
    fn show_dialog_buttons<S>(
        self,
        ctx: &egui::Context,
        open: &mut bool,
        state: &mut S,
        body: impl FnOnce(&mut egui::Ui, &mut S),
        buttons: impl FnOnce(&mut egui::Ui, &mut S),
    ) -> Shown<()>;

    /// [`WindowExt::show_dialog`], and true when Enter asks for the default
    /// action in this frame.
    fn show_dialog_enter<R>(
        self,
        ctx: &egui::Context,
        open: &mut bool,
        body: impl FnOnce(&mut egui::Ui) -> R,
    ) -> (Shown<R>, bool);

    /// Show a floating panel while `open` is true: the same keys as a
    /// dialog, with the collapse triangle left as the builder set it.
    fn show_panel<R>(
        self,
        ctx: &egui::Context,
        open: &mut bool,
        body: impl FnOnce(&mut egui::Ui) -> R,
    ) -> Shown<R>;

    /// Show a window the user must answer with one of its buttons (a
    /// running job, a recovery choice): no collapse triangle, no close
    /// button, and Escape does nothing, because no answer is the harmless
    /// one. The windows under it leave the keys alone while it is shown.
    fn show_required<R>(
        self,
        ctx: &egui::Context,
        body: impl FnOnce(&mut egui::Ui) -> R,
    ) -> Shown<R>;
}

impl WindowExt for egui::Window<'_> {
    fn show_dialog<R>(
        self,
        ctx: &egui::Context,
        open: &mut bool,
        body: impl FnOnce(&mut egui::Ui) -> R,
    ) -> Shown<R> {
        let body = |ui: &mut egui::Ui| fit(ui, body);
        show(self.collapsible(false), ctx, open, false, body).0
    }

    fn show_dialog_buttons<S>(
        self,
        ctx: &egui::Context,
        open: &mut bool,
        state: &mut S,
        body: impl FnOnce(&mut egui::Ui, &mut S),
        buttons: impl FnOnce(&mut egui::Ui, &mut S),
    ) -> Shown<()> {
        let both = |ui: &mut egui::Ui| {
            fit(ui, |ui| body(ui, state));
            let top = ui.min_rect().bottom();
            buttons(ui, state);
            let height = ui.min_rect().bottom() - top;
            Fit::update(ui.ctx(), ui.layer_id(), |fit| fit.buttons = height);
        };
        show(self.collapsible(false), ctx, open, false, both).0
    }

    fn show_dialog_enter<R>(
        self,
        ctx: &egui::Context,
        open: &mut bool,
        body: impl FnOnce(&mut egui::Ui) -> R,
    ) -> (Shown<R>, bool) {
        let body = |ui: &mut egui::Ui| fit(ui, body);
        show(self.collapsible(false), ctx, open, true, body)
    }

    fn show_panel<R>(
        self,
        ctx: &egui::Context,
        open: &mut bool,
        body: impl FnOnce(&mut egui::Ui) -> R,
    ) -> Shown<R> {
        show(self, ctx, open, false, |ui| fit(ui, body)).0
    }

    fn show_required<R>(
        self,
        ctx: &egui::Context,
        body: impl FnOnce(&mut egui::Ui) -> R,
    ) -> Shown<R> {
        let out = self.collapsible(false).show(ctx, |ui| fit(ui, body));
        if let Some(r) = &out {
            Fit::measure(ctx, r);
            track(ctx, r.response.layer_id);
        }
        out
    }
}

fn show<R>(
    window: egui::Window<'_>,
    ctx: &egui::Context,
    open: &mut bool,
    want_enter: bool,
    body: impl FnOnce(&mut egui::Ui) -> R,
) -> (Shown<R>, bool) {
    if !*open {
        return (None, false);
    }
    // Asked before the body runs: a combo box inside the window closes on
    // the same Escape, and must not take the window with it.
    let popup_before = popup_open(ctx);
    let mut shown = true;
    let out = window.open(&mut shown).show(ctx, body);
    let Some(layer) = out.as_ref().map(|r| r.response.layer_id) else {
        *open = false;
        return (out, false);
    };
    if !shown {
        // The close button.
        *open = false;
        forget(ctx, layer);
        return (out, false);
    }
    if let Some(r) = &out {
        Fit::measure(ctx, r);
    }
    track(ctx, layer);
    let mut enter = false;
    if is_top(ctx, layer) && !overlay_open(ctx) && !popup_before {
        if escape_pressed(ctx) {
            *open = false;
            forget(ctx, layer);
        } else if want_enter && !popup_open(ctx) && ctx.memory(|m| m.focused()).is_none() {
            enter = ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter));
        }
    }
    (out, enter)
}

/// How a window's contents fit on the screen, as of its last frame.
#[derive(Clone, Copy)]
struct Fit {
    /// The body is taller than the room there is, and scrolls.
    scrolls: bool,
    /// Where the body begins on the screen.
    top: f32,
    /// The height of the buttons that stay below it.
    buttons: f32,
    /// The height of the rest: the title bar and the margins.
    frame: f32,
}

impl Default for Fit {
    fn default() -> Self {
        Fit {
            scrolls: false,
            top: 0.0,
            buttons: 0.0,
            frame: 60.0,
        }
    }
}

impl Fit {
    fn id(layer: egui::LayerId) -> egui::Id {
        layer.id.with("dialog_fit")
    }

    fn update(ctx: &egui::Context, layer: egui::LayerId, change: impl FnOnce(&mut Fit)) {
        ctx.data_mut(|d| change(d.get_temp_mut_or_default::<Fit>(Self::id(layer))));
    }

    /// Note what the window needs beside its contents. A folded panel shows
    /// none and says nothing.
    fn measure<R>(ctx: &egui::Context, shown: &egui::InnerResponse<Option<R>>) {
        if shown.inner.is_some() {
            // Not the window's height without the body's: a window is cut at
            // the edge of the screen, and that would hide what does not fit.
            let top = shown.response.rect.top();
            let style = ctx.global_style();
            let below = style.spacing.window_margin.bottomf() + style.visuals.window_stroke.width;
            Self::update(ctx, shown.response.layer_id, |fit| {
                fit.frame = (fit.top - top).clamp(0.0, 200.0) + below;
            });
        }
    }
}

/// Draw a window's `body`, in a scroll area when it is taller than the screen
/// has room for. One that fits is drawn as it is: what fills the window's
/// height goes on doing so. The body has the same ids either way, so a field
/// that is typed in keeps the keyboard when the scroll bar comes.
fn fit<R>(ui: &mut egui::Ui, body: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let (ctx, layer) = (ui.ctx().clone(), ui.layer_id());
    let now = ctx
        .data(|d| d.get_temp::<Fit>(Fit::id(layer)))
        .unwrap_or_default();
    let room = (ctx.content_rect().height() - now.frame - now.buttons).max(80.0);
    let top = ui.cursor().top();
    let same_ids = egui::UiBuilder::new().scope_id(ui.scope_id());
    let (out, content) = if now.scrolls {
        let out = egui::ScrollArea::vertical()
            .id_salt("dialog_scroll")
            // As wide as the window: the wheel works beside narrow contents too.
            .auto_shrink([false, true])
            .max_height(room)
            .min_scrolled_height(room)
            .show(ui, |ui| {
                // What asks for all the height there is gets a finite one.
                ui.set_max_height(room);
                ui.scope_builder(same_ids, body).inner
            });
        (out.inner, out.content_size.y)
    } else {
        let out = ui.scope_builder(same_ids, body);
        (out.inner, out.response.rect.height())
    };
    let scrolls = content > room + 1.0;
    if scrolls != now.scrolls {
        ctx.request_repaint();
    }
    Fit::update(&ctx, layer, |fit| {
        fit.scrolls = scrolls;
        fit.top = top;
    });
    out
}

/// A text field for a list of any length in a dialog: `rows` lines high,
/// growing to `most`, and scrolling from there on.
pub fn long_text(
    ui: &mut egui::Ui,
    id: &str,
    text: &mut String,
    rows: usize,
    most: usize,
    width: f32,
) -> egui::Response {
    let line = ui.text_style_height(&egui::TextStyle::Body);
    let height = line * most as f32 + 2.0 * ui.spacing().button_padding.y;
    egui::ScrollArea::vertical()
        .id_salt(id)
        .max_height(height)
        .min_scrolled_height(height)
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(text)
                    .desired_rows(rows)
                    .desired_width(width),
            )
        })
        .inner
}

/// Whether an Escape press should close a window: not while a text field
/// has the keyboard (Escape belongs to it) or a menu or popup is open
/// (Escape closes that first). Consumes the key when it answers true.
pub fn escape_pressed(ctx: &egui::Context) -> bool {
    if ctx.egui_wants_keyboard_input() || popup_open(ctx) {
        return false;
    }
    ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
}

pub(crate) fn popup_open(ctx: &egui::Context) -> bool {
    egui::Popup::is_any_open(ctx) || ctx.any_popup_open()
}

/// Something drawn over every window (the command palette) owns the keys
/// in this frame: call it each frame the overlay is open.
pub fn claim_keys(ctx: &egui::Context) {
    let pass = ctx.cumulative_pass_nr();
    ctx.data_mut(|d| d.insert_temp(overlay_id(), Overlay(pass)));
}

fn overlay_open(ctx: &egui::Context) -> bool {
    let pass = ctx.cumulative_pass_nr();
    ctx.data(|d| d.get_temp::<Overlay>(overlay_id()))
        .is_some_and(|Overlay(seen)| seen + 1 >= pass)
}

/// Note that the window of `layer` is open in this frame. [`show`] does it
/// for every window; a window drawn another way (the confirmation of
/// `confirm.rs`, which always takes the keys) calls it so the windows
/// under it leave Escape alone.
pub fn track(ctx: &egui::Context, layer: egui::LayerId) {
    let pass = ctx.cumulative_pass_nr();
    ctx.data_mut(|d| {
        let open = d.get_temp_mut_or_default::<Open>(open_id());
        open.0.retain(|(l, seen)| *l != layer && seen + 1 >= pass);
        open.0.push((layer, pass));
    });
}

/// The window of `layer` closed: the one under it is the topmost again.
pub fn forget(ctx: &egui::Context, layer: egui::LayerId) {
    ctx.data_mut(|d| {
        d.get_temp_mut_or_default::<Open>(open_id())
            .0
            .retain(|(l, _)| *l != layer);
    });
}

/// Whether `layer` is the topmost of the windows shown in this frame or
/// the one before (a window drawn later in the frame is known from the
/// last one).
fn is_top(ctx: &egui::Context, layer: egui::LayerId) -> bool {
    let pass = ctx.cumulative_pass_nr();
    let open: Vec<egui::LayerId> = ctx.data(|d| {
        d.get_temp::<Open>(open_id())
            .map(|o| {
                o.0.iter()
                    .filter(|(_, seen)| seen + 1 >= pass)
                    .map(|(l, _)| *l)
                    .collect()
            })
            .unwrap_or_default()
    });
    // Back to front: the last of ours in egui's order is the topmost.
    let top = ctx.memory(|m| m.layer_ids().filter(|l| open.contains(l)).last());
    top.is_none_or(|top| top == layer)
}

fn open_id() -> egui::Id {
    egui::Id::unique("dialog_open_windows")
}

fn overlay_id() -> egui::Id {
    egui::Id::unique("dialog_overlay")
}

/// The open windows: each layer with the pass it was last shown in.
#[derive(Clone, Default)]
struct Open(Vec<(egui::LayerId, u64)>);

/// The pass in which an overlay last claimed the keys.
#[derive(Clone, Copy)]
struct Overlay(u64);

/// What the tests of a dialog need: frames in the headless harness and
/// key presses.
#[cfg(test)]
pub mod testing {
    use eframe::egui;

    /// One frame that draws `f`, with `events` as its input.
    pub fn frame(ctx: &egui::Context, events: Vec<egui::Event>, mut f: impl FnMut(&mut egui::Ui)) {
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(1200.0, 800.0),
            )),
            events,
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| f(ui));
        out.drop_without_applying_deltas();
    }

    /// Where the open windows are.
    pub fn rects(ctx: &egui::Context) -> Vec<egui::Rect> {
        let open = ctx.data(|d| d.get_temp::<super::Open>(super::open_id()));
        let layers = open.unwrap_or_default().0.into_iter();
        layers
            .filter_map(|(layer, _)| ctx.memory(|m| m.area_rect(layer.id)))
            .collect()
    }

    /// A press of `key`.
    pub fn key(key: egui::Key) -> Vec<egui::Event> {
        vec![egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }]
    }

    /// Draw a dialog for a few frames, press Escape, and draw it once more
    /// (#1698: every dialog closes on Escape).
    pub fn frames_then_escape(ctx: &egui::Context, mut f: impl FnMut(&mut egui::Ui)) {
        for _ in 0..3 {
            frame(ctx, vec![], &mut f);
        }
        frame(ctx, key(egui::Key::Escape), &mut f);
        frame(ctx, vec![], &mut f);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame<T>(
        ctx: &egui::Context,
        events: Vec<egui::Event>,
        mut f: impl FnMut(&egui::Context) -> T,
    ) {
        testing::frame(ctx, events, |ui| {
            f(ui.ctx());
        });
    }

    use testing::key;

    /// Two dialogs, "a" under "b" (the later one opens on top). The layer
    /// of "a".
    fn two(ctx: &egui::Context, a: &mut bool, b: &mut bool) -> Option<egui::LayerId> {
        let shown = window("a").show_dialog(ctx, a, |ui| ui.label("a"));
        window("b").show_dialog(ctx, b, |ui| ui.label("b"));
        shown.map(|r| r.response.layer_id)
    }

    /// #2170: contents that outgrow the screen scroll to their end, and fit
    /// again when they are shorter. The window is 800 high here.
    #[test]
    fn a_window_scrolls_only_what_does_not_fit() {
        for required in [false, true] {
            let ctx = egui::Context::default();
            crate::theme::apply_current(&ctx);
            let mut rows = 3;
            let mut last = egui::Rect::NOTHING;
            let mut draw = |rows: usize, events: Vec<egui::Event>| {
                let mut seen = false;
                frame(&ctx, events, |ctx| {
                    let body = |ui: &mut egui::Ui| {
                        for n in 0..rows {
                            last = ui.label(format!("row {n}")).rect;
                        }
                        seen = ui.clip_rect().contains_rect(last);
                    };
                    let window = window("d").default_pos([60.0, 96.0]);
                    if required {
                        window.show_required(ctx, body);
                    } else {
                        window.show_dialog(ctx, &mut true, body);
                    }
                });
                (seen, testing::rects(&ctx)[0])
            };
            for _ in 0..4 {
                draw(rows, vec![]);
            }
            let (seen, small) = draw(rows, vec![]);
            assert!(seen && small.height() < 200.0, "{small:?}");
            rows = 400;
            for _ in 0..4 {
                draw(rows, vec![]);
            }
            let (seen, tall) = draw(rows, vec![]);
            assert!(!seen, "the last row is further down");
            assert!(tall.top() >= -0.5 && tall.bottom() <= 800.5, "{tall:?}");
            let mut end = false;
            for _ in 0..90 {
                let wheel = egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: egui::vec2(0.0, -100.0),
                    phase: egui::TouchPhase::Move,
                    source: egui::MouseWheelSource::Unknown,
                    modifiers: egui::Modifiers::NONE,
                };
                let over = egui::Event::PointerMoved(tall.center());
                end |= draw(rows, vec![over, wheel]).0;
            }
            assert!(end, "the wheel reaches the last row");
            for _ in 0..6 {
                draw(3, vec![]);
            }
            assert!(draw(3, vec![]).0, "it fits again");
        }
    }

    #[test]
    fn escape_closes_a_dialog() {
        let ctx = egui::Context::default();
        let mut open = true;
        let draw = |ctx: &egui::Context, open: &mut bool| {
            window("d").show_dialog(ctx, open, |ui| ui.label("x"));
        };
        frame(&ctx, vec![], |ctx| draw(ctx, &mut open));
        assert!(open);
        frame(&ctx, key(egui::Key::Enter), |ctx| draw(ctx, &mut open));
        assert!(open, "only Escape closes");
        frame(&ctx, key(egui::Key::Escape), |ctx| draw(ctx, &mut open));
        assert!(!open);
    }

    #[test]
    fn one_escape_closes_only_the_topmost_dialog() {
        let ctx = egui::Context::default();
        let (mut a, mut b) = (true, true);
        frame(&ctx, vec![], |ctx| two(ctx, &mut a, &mut b));
        frame(&ctx, vec![], |ctx| two(ctx, &mut a, &mut b));
        frame(&ctx, key(egui::Key::Escape), |ctx| two(ctx, &mut a, &mut b));
        assert!(a && !b, "the first Escape closes the top one only");
        frame(&ctx, key(egui::Key::Escape), |ctx| two(ctx, &mut a, &mut b));
        assert!(!a && !b, "the second Escape closes the one under it");
    }

    #[test]
    fn the_topmost_is_the_one_in_front_not_the_last_drawn() {
        let ctx = egui::Context::default();
        let (mut a, mut b) = (true, true);
        let mut layer = None;
        frame(&ctx, vec![], |ctx| layer = two(ctx, &mut a, &mut b));
        frame(&ctx, vec![], |ctx| two(ctx, &mut a, &mut b));
        // The user brings "a" to the front.
        ctx.move_to_top(layer.expect("a is shown"));
        frame(&ctx, vec![], |ctx| two(ctx, &mut a, &mut b));
        frame(&ctx, key(egui::Key::Escape), |ctx| two(ctx, &mut a, &mut b));
        assert!(!a && b);
    }

    /// A window that must be answered stays on Escape, and so does the
    /// dialog under it.
    #[test]
    fn a_required_window_ignores_escape_and_shields_the_ones_under_it() {
        let ctx = egui::Context::default();
        let mut under = true;
        let draw = |ctx: &egui::Context, under: &mut bool| {
            window("under").show_dialog(ctx, under, |ui| ui.label("x"));
            window("required")
                .show_required(ctx, |ui| ui.label("choose"))
                .is_some()
        };
        frame(&ctx, vec![], |ctx| draw(ctx, &mut under));
        frame(&ctx, vec![], |ctx| draw(ctx, &mut under));
        let mut shown = false;
        frame(&ctx, key(egui::Key::Escape), |ctx| {
            shown = draw(ctx, &mut under)
        });
        assert!(shown && under);
    }

    #[test]
    fn escape_is_left_to_a_focused_text_field() {
        let ctx = egui::Context::default();
        let field = egui::Id::unique("dialog_test_field");
        let mut text = String::new();
        let mut open = true;
        let mut draw = |ctx: &egui::Context, open: &mut bool| {
            window("d").show_dialog(ctx, open, |ui| {
                ui.add(egui::TextEdit::singleline(&mut text).id(field));
                // The field keeps the keyboard (as one consuming Escape for
                // its own purpose does).
                ui.memory_mut(|m| m.request_focus(field));
            });
        };
        frame(&ctx, vec![], |ctx| draw(ctx, &mut open));
        frame(&ctx, vec![], |ctx| draw(ctx, &mut open));
        frame(&ctx, key(egui::Key::Escape), |ctx| draw(ctx, &mut open));
        assert!(open);
    }

    #[test]
    fn escape_is_left_to_an_overlay() {
        let ctx = egui::Context::default();
        let mut open = true;
        let draw = |ctx: &egui::Context, open: &mut bool, overlay: bool| {
            window("d").show_dialog(ctx, open, |ui| ui.label("x"));
            if overlay {
                claim_keys(ctx);
            }
        };
        frame(&ctx, vec![], |ctx| draw(ctx, &mut open, true));
        frame(&ctx, key(egui::Key::Escape), |ctx| {
            draw(ctx, &mut open, true)
        });
        assert!(open, "the overlay owns Escape");
        frame(&ctx, vec![], |ctx| draw(ctx, &mut open, false));
        frame(&ctx, vec![], |ctx| draw(ctx, &mut open, false));
        frame(&ctx, key(egui::Key::Escape), |ctx| {
            draw(ctx, &mut open, false)
        });
        assert!(!open);
    }

    #[test]
    fn a_dialog_has_no_collapse_triangle_and_a_panel_keeps_it() {
        // egui folds a window on a double click of its title bar only when
        // it is collapsible; the fold is the state its memory keeps.
        let folded = |dialog: bool| {
            let ctx = egui::Context::default();
            let mut open = true;
            let mut bar = egui::pos2(0.0, 0.0);
            let mut id = egui::Id::NULL;
            let mut draw = |ctx: &egui::Context, open: &mut bool, bar: &mut egui::Pos2| {
                let w = if dialog { window("w") } else { panel("w") };
                let w = w.default_pos(egui::pos2(100.0, 100.0)).default_width(300.0);
                let r = if dialog {
                    w.show_dialog(ctx, open, |ui| ui.label("body"))
                } else {
                    w.show_panel(ctx, open, |ui| ui.label("body"))
                };
                if let Some(r) = r {
                    *bar = r.response.rect.center_top() + egui::vec2(0.0, 12.0);
                    id = r.response.layer_id.id;
                }
            };
            for _ in 0..3 {
                frame(&ctx, vec![], |ctx| draw(ctx, &mut open, &mut bar));
            }
            let press = |pos, pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            frame(&ctx, vec![egui::Event::PointerMoved(bar)], |ctx| {
                draw(ctx, &mut open, &mut bar)
            });
            for _ in 0..2 {
                frame(&ctx, vec![press(bar, true)], |ctx| {
                    draw(ctx, &mut open, &mut bar)
                });
                frame(&ctx, vec![press(bar, false)], |ctx| {
                    draw(ctx, &mut open, &mut bar)
                });
            }
            frame(&ctx, vec![], |ctx| draw(ctx, &mut open, &mut bar));
            let id = id.with("collapsing");
            egui::collapsing_header::CollapsingState::load(&ctx, id).is_some_and(|s| !s.is_open())
        };
        assert!(folded(false), "a panel folds on a title double click");
        assert!(!folded(true), "a dialog does not");
    }

    #[test]
    fn enter_runs_the_default_action_unless_a_widget_has_the_keyboard() {
        let ctx = egui::Context::default();
        let field = egui::Id::unique("dialog_test_multiline");
        let mut text = String::new();
        let mut open = true;
        let mut draw = |ctx: &egui::Context, open: &mut bool, focus: bool| -> bool {
            window("d")
                .show_dialog_enter(ctx, open, |ui| {
                    ui.add(egui::TextEdit::multiline(&mut text).id(field));
                    if focus {
                        ui.memory_mut(|m| m.request_focus(field));
                    }
                })
                .1
        };
        let mut fired = false;
        frame(&ctx, vec![], |ctx| fired |= draw(ctx, &mut open, false));
        frame(&ctx, key(egui::Key::Enter), |ctx| {
            fired |= draw(ctx, &mut open, false)
        });
        assert!(fired, "Enter runs the default action");
        assert!(open, "Enter alone does not close the dialog");
        // A multi-line edit has the keyboard: Enter is its new line.
        let mut fired = false;
        frame(&ctx, vec![], |ctx| fired |= draw(ctx, &mut open, true));
        frame(&ctx, vec![], |ctx| fired |= draw(ctx, &mut open, true));
        frame(&ctx, key(egui::Key::Enter), |ctx| {
            fired |= draw(ctx, &mut open, true)
        });
        assert!(!fired, "Enter in a multi-line edit fires nothing");
    }
}
