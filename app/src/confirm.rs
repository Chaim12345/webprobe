//! The one confirmation dialog for actions that remove the user's data at
//! once (#1700): Clear issues, Clear cookie jar, Clear history, ...
//!
//! Every caller gets the same look, wording and keys: the question names
//! what goes and how many ("Remove 214 issues?"), the action button repeats
//! the verb, Enter confirms and Escape (or Cancel, or the window's close
//! button) cancels.
//!
//! Which dialog is open is kept in egui's memory under the caller's id, so
//! a caller needs no state of its own:
//!
//! ```ignore
//! let id = egui::Id::unique("confirm_clear_things");
//! if ui.button("Clear things").clicked() {
//!     confirm::open(ui.ctx(), id);
//! }
//! if confirm::show(ui.ctx(), id, || Confirm::remove("Clear things", n, "thing", "things")) {
//!     things.clear();
//! }
//! ```

use eframe::egui::{self, RichText};

use crate::theme;

/// What a confirmation dialog says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confirm {
    /// Window title: the action's name ("Clear issues").
    pub title: String,
    /// The question, naming the count ("Remove 214 issues?").
    pub question: String,
    /// A second, dimmer line (what happens to the data); empty for none.
    pub detail: String,
    /// The confirming button's label ("Remove").
    pub action: String,
}

/// "Remove 214 issues?", "Remove 1 issue?".
pub fn count_question(verb: &str, n: usize, one: &str, many: &str) -> String {
    format!("{verb} {n} {}?", if n == 1 { one } else { many })
}

impl Confirm {
    /// The usual dialog of a clear-all button: "Remove `n` `things`?", the
    /// note that it cannot be undone, and a Remove button.
    pub fn remove(title: &str, n: usize, one: &str, many: &str) -> Self {
        Confirm {
            title: title.to_string(),
            question: count_question("Remove", n, one, many),
            detail: "This cannot be undone.".to_string(),
            action: "Remove".to_string(),
        }
    }
}

/// Draw the dialog. `Some(true)` when the user confirmed (the action button
/// or Enter), `Some(false)` when they cancelled (Cancel, Escape or the
/// close button), `None` while it stays open.
pub fn dialog(ctx: &egui::Context, c: &Confirm) -> Option<bool> {
    let mut open = true;
    let mut answer = None;
    // A confirmation always takes Enter and Escape, so it draws its own
    // window and tells `dialog` about it: the windows under it then leave
    // the keys alone.
    let shown = crate::dialog::window(c.title.as_str())
        .default_pos(theme::window_pos(ctx))
        .open(&mut open)
        .resizable(false)
        .show(ctx, |ui| {
            ui.label(
                RichText::new(c.question.as_str())
                    .size(12.5)
                    .color(theme::ink()),
            );
            if !c.detail.is_empty() {
                ui.label(
                    RichText::new(c.detail.as_str())
                        .size(12.5)
                        .color(theme::ink_dim()),
                );
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .button(c.action.as_str())
                        .on_hover_text("Enter")
                        .clicked()
                    {
                        answer = Some(true);
                    }
                    if ui.button("Cancel").on_hover_text("Escape").clicked() {
                        answer = Some(false);
                    }
                });
            });
        });
    // Escape wins when both keys arrive in one frame: cancelling is the
    // answer that loses nothing.
    let (enter, escape) = ctx.input_mut(|i| {
        (
            i.consume_key(egui::Modifiers::NONE, egui::Key::Enter),
            i.consume_key(egui::Modifiers::NONE, egui::Key::Escape),
        )
    });
    let answer = if escape || !open {
        Some(false)
    } else if enter {
        Some(true)
    } else {
        answer
    };
    if let Some(layer) = shown.map(|r| r.response.layer_id) {
        if answer.is_some() {
            crate::dialog::forget(ctx, layer);
        } else {
            crate::dialog::track(ctx, layer);
        }
    }
    answer
}

/// Ask: the dialog of `id` is drawn by [`show`] from the next frame on.
pub fn open(ctx: &egui::Context, id: egui::Id) {
    // The dialog owns the keyboard: Enter must not also reach a text field
    // that had the focus.
    ctx.memory_mut(|m| {
        if let Some(focused) = m.focused() {
            m.surrender_focus(focused);
        }
    });
    let pass = ctx.cumulative_pass_nr();
    ctx.data_mut(|d| d.insert_temp(id, Asked(pass)));
}

/// Whether the dialog of `id` is waiting for an answer.
#[cfg(test)]
pub fn is_open(ctx: &egui::Context, id: egui::Id) -> bool {
    ctx.data(|d| d.get_temp::<Asked>(id)).is_some()
}

/// Draw the dialog of `id` while it is open (call this every frame). True
/// on the one frame the user confirms; the caller then does the action.
/// `what` is asked each frame, so the count in the question stays current.
pub fn show(ctx: &egui::Context, id: egui::Id, what: impl FnOnce() -> Confirm) -> bool {
    let Some(Asked(pass)) = ctx.data(|d| d.get_temp::<Asked>(id)) else {
        return false;
    };
    // Not in the frame that asked: the Enter or click that opened the
    // dialog must not also answer it.
    if pass == ctx.cumulative_pass_nr() {
        return false;
    }
    match dialog(ctx, &what()) {
        None => false,
        Some(answer) => {
            ctx.data_mut(|d| d.remove::<Asked>(id));
            answer
        }
    }
}

/// The pass in which the dialog was asked for.
#[derive(Clone, Copy)]
struct Asked(u64);

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(ctx: &egui::Context, events: Vec<egui::Event>, mut f: impl FnMut(&egui::Context)) {
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(900.0, 600.0),
            )),
            events,
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| f(ui.ctx()));
        out.drop_without_applying_deltas();
    }

    fn key(key: egui::Key) -> Vec<egui::Event> {
        vec![egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }]
    }

    fn what() -> Confirm {
        Confirm::remove("Clear things", 3, "thing", "things")
    }

    #[test]
    fn the_question_names_the_count() {
        assert_eq!(
            count_question("Remove", 214, "issue", "issues"),
            "Remove 214 issues?"
        );
        assert_eq!(
            count_question("Remove", 1, "issue", "issues"),
            "Remove 1 issue?"
        );
        let c = Confirm::remove("Clear cookie jar", 2, "cookie", "cookies");
        assert_eq!(c.question, "Remove 2 cookies?");
        assert_eq!(c.action, "Remove");
        assert_eq!(c.detail, "This cannot be undone.");
        assert_eq!(c.title, "Clear cookie jar");
    }

    #[test]
    fn nothing_is_confirmed_until_asked() {
        let ctx = egui::Context::default();
        let id = egui::Id::unique("t");
        let mut confirmed = false;
        frame(&ctx, key(egui::Key::Enter), |ctx| {
            confirmed |= show(ctx, id, what);
        });
        assert!(!confirmed);
        assert!(!is_open(&ctx, id));
    }

    #[test]
    fn enter_confirms_once_and_closes() {
        let ctx = egui::Context::default();
        let id = egui::Id::unique("t");
        let mut confirmed = 0;
        // The frame that asks does not answer, even with Enter held.
        frame(&ctx, key(egui::Key::Enter), |ctx| {
            open(ctx, id);
            confirmed += usize::from(show(ctx, id, what));
        });
        assert_eq!(confirmed, 0);
        assert!(is_open(&ctx, id));
        // It stays open while no key arrives.
        frame(&ctx, vec![], |ctx| {
            confirmed += usize::from(show(ctx, id, what));
        });
        assert_eq!(confirmed, 0);
        assert!(is_open(&ctx, id));
        frame(&ctx, key(egui::Key::Enter), |ctx| {
            confirmed += usize::from(show(ctx, id, what));
        });
        assert_eq!(confirmed, 1);
        assert!(!is_open(&ctx, id));
        frame(&ctx, key(egui::Key::Enter), |ctx| {
            confirmed += usize::from(show(ctx, id, what));
        });
        assert_eq!(confirmed, 1, "a closed dialog confirms nothing");
    }

    #[test]
    fn escape_cancels() {
        let ctx = egui::Context::default();
        let id = egui::Id::unique("t");
        let mut confirmed = false;
        frame(&ctx, vec![], |ctx| open(ctx, id));
        frame(&ctx, key(egui::Key::Escape), |ctx| {
            confirmed |= show(ctx, id, what);
        });
        assert!(!confirmed);
        assert!(!is_open(&ctx, id));
        // Enter after the cancel does nothing.
        frame(&ctx, key(egui::Key::Enter), |ctx| {
            confirmed |= show(ctx, id, what);
        });
        assert!(!confirmed);
    }

    #[test]
    fn escape_wins_over_enter_in_one_frame() {
        let ctx = egui::Context::default();
        let mut events = key(egui::Key::Enter);
        events.extend(key(egui::Key::Escape));
        let mut answer = None;
        frame(&ctx, events, |ctx| answer = dialog(ctx, &what()));
        assert_eq!(answer, Some(false));
    }

    #[test]
    fn dialogs_are_kept_apart_by_id() {
        let ctx = egui::Context::default();
        let (a, b) = (egui::Id::unique("a"), egui::Id::unique("b"));
        frame(&ctx, vec![], |ctx| open(ctx, a));
        let mut confirmed_b = false;
        frame(&ctx, key(egui::Key::Enter), |ctx| {
            confirmed_b |= show(ctx, b, what);
        });
        assert!(!confirmed_b);
        assert!(is_open(&ctx, a));
    }
}
