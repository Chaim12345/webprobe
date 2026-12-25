//! What a button of a message pane works out for the message on screen, and
//! marks in its lines: Repeater's "Reflections" (#2101) and "Compare"
//! (#2093). A small message is done within the frame, a large one on a
//! worker.

use crate::background_view::{Build, FRAME_ROWS, Stop};
use std::sync::Arc;

/// Bytes worked through within a frame; for more there is a worker.
pub const FRAME_BYTES: usize = 64 * 1024;

/// Marks drawn in one message, so that a long line full of them does not slow
/// the frames down.
pub const MAX_MARKS: usize = 5_000;

/// What a button takes of a pane's row of tabs, with the gap beside it.
pub const BUTTON_ROOM: f32 = 40.0;

/// The lines of a view, each with what kind of line it is.
pub type Lines<K> = Arc<Vec<(K, String)>>;

/// Lines as one text, and where in it each starts.
pub struct Text {
    pub all: String,
    starts: Vec<usize>,
}

impl Text {
    pub fn of<K>(lines: &[(K, String)]) -> Text {
        let mut text = Text {
            all: String::new(),
            starts: Vec::with_capacity(lines.len()),
        };
        for (_, line) in lines {
            text.starts.push(text.all.len());
            text.all.push_str(line);
            text.all.push('\n');
        }
        text
    }

    pub fn lines(&self) -> usize {
        self.starts.len()
    }

    /// The line that holds byte `at`.
    fn line_at(&self, at: usize) -> usize {
        self.starts.partition_point(|s| *s <= at).saturating_sub(1)
    }

    /// Where line `n` is, without the line end that was put after it.
    fn line(&self, n: usize) -> (usize, usize) {
        let next = self.starts.get(n + 1).copied();
        (self.starts[n], next.unwrap_or(self.all.len()) - 1)
    }

    /// The part of `start..end` in each line it goes through, as the line's
    /// number and bytes into that line.
    pub fn in_lines(&self, start: usize, end: usize, mut each: impl FnMut(usize, usize, usize)) {
        for n in self.line_at(start)..self.lines() {
            let (from, to) = self.line(n);
            if from >= end {
                break;
            }
            let (a, b) = (start.max(from), end.min(to));
            if a < b {
                each(n, a - from, b - from);
            }
        }
    }

    /// The character at byte `at`, or the last one of its line: what to mark
    /// for something that is not there. None in an empty line.
    pub fn beside(&self, at: usize) -> Option<(usize, usize, usize)> {
        if self.starts.is_empty() {
            return None;
        }
        let n = self.line_at(at);
        let (from, to) = self.line(n);
        let line = &self.all[from..to];
        let at = at - from;
        let (start, c) = (line.char_indices())
            .find(|(i, _)| *i >= at)
            .or_else(|| line.char_indices().next_back())?;
        Some((n, start, start + c.len_utf8()))
    }
}

/// The work for one message: `A` is what was asked, `F` what was found.
pub struct Job<A, F> {
    offered: bool,
    asked: Option<(String, Arc<A>)>,
    /// Of `asked`, in the view the key names.
    found: Option<(String, Arc<F>)>,
    build: Build<F>,
}

impl<A, F> Default for Job<A, F> {
    fn default() -> Self {
        Job {
            offered: false,
            asked: None,
            found: None,
            build: Build::default(),
        }
    }
}

impl<A: Send + Sync + 'static, F: Send + 'static> Job<A, F> {
    /// Offer the button for the message shown next. `key` names all that is
    /// asked; `asked` is only called for another one, and neither while the
    /// button is off.
    pub fn offer(&mut self, on: bool, key: impl FnOnce() -> String, asked: impl FnOnce() -> A) {
        self.offered = true;
        if !on {
            self.forget();
            return;
        }
        let key = key();
        if self.asked.as_ref().is_none_or(|(k, _)| *k != key) {
            self.asked = Some((key, Arc::new(asked())));
        }
    }

    /// Offer the button with nothing asked yet.
    pub fn offer_later(&mut self) {
        self.offered = true;
        self.forget();
    }

    pub fn is_asked(&self) -> bool {
        self.asked.is_some()
    }

    fn forget(&mut self) {
        self.asked = None;
        self.found = None;
        self.build.cancel();
    }

    /// Whether the button was offered for this frame; the offer is taken.
    pub fn take_offer(&mut self) -> bool {
        let offered = std::mem::take(&mut self.offered);
        if !offered {
            self.forget();
        }
        offered
    }

    /// What `make` finds in the view that `view` names; `None` while it runs.
    pub fn get(
        &mut self,
        ctx: &egui::Context,
        name: &'static str,
        view: &str,
        bytes: impl FnOnce(&A) -> usize,
        make: impl FnOnce(&A, &Stop) -> F + Send + 'static,
    ) -> Option<Arc<F>> {
        let (key, asked) = self.asked.as_ref()?;
        let key = format!("{view}|{key}");
        if self.found.as_ref().is_none_or(|(k, _)| *k != key) {
            self.found = None;
            let large = bytes(asked) > FRAME_BYTES;
            let rows = if large { FRAME_ROWS + 1 } else { 0 };
            let asked = asked.clone();
            let make = move |stop: &Stop| make(&asked, stop);
            let found = self.build.get(ctx, name, &key, rows, make)?;
            self.found = Some((key, Arc::new(found)));
        }
        self.done()
    }

    /// What was found last, if it is of what is asked now.
    pub fn done(&self) -> Option<Arc<F>> {
        self.found.as_ref().map(|(_, found)| found.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_range_is_split_over_its_lines() {
        let text = Text::of(&[
            ((), "ab".to_string()),
            ((), String::new()),
            ((), "cé".into()),
        ]);
        assert_eq!(text.all, "ab\n\ncé\n");
        let split = |a, b| {
            let mut out = Vec::new();
            text.in_lines(a, b, |n, s, e| out.push((n, s, e)));
            out
        };
        assert_eq!(split(0, 1), [(0, 0, 1)]);
        assert_eq!(split(1, 5), [(0, 1, 2), (2, 0, 1)]);
        assert_eq!(split(2, 4), [], "line ends only");
        assert_eq!(split(0, text.all.len()), [(0, 0, 2), (2, 0, 3)]);
        assert_eq!(text.beside(0), Some((0, 0, 1)));
        assert_eq!(text.beside(2), Some((0, 1, 2)), "the last of its line");
        assert_eq!(text.beside(3), None, "an empty line");
        assert_eq!(text.beside(text.all.len()), Some((2, 1, 3)));
        assert_eq!(Text::of::<()>(&[]).beside(0), None);
    }
}
