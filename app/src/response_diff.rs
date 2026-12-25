//! The "Compare" button of Repeater's response pane (#2093): what differs
//! from the first or the previous response of the tab, marked in the response
//! itself, or from all of them, with what varies between those greyed out.

use crate::background_view::Stop;
use crate::pane_job::{Job, Lines, MAX_MARKS, Text};
use crate::{compare_view, pane_job, theme};
use eframe::egui::{self, Color32, RichText, Ui};
use std::sync::Arc;
use webprobe_core::compare::{self, Against, Kind};

/// The responses compared with at most: the ones nearest to the one shown.
pub const MAX_OTHERS: usize = 50;

/// Bytes, of all the responses together, that are compared within a frame:
/// two texts with little in common take far longer than reading them.
const FRAME_BYTES: usize = 4 * 1024;

/// Characters of another response that a tooltip shows.
const MAX_SHOWN: usize = 300;

/// What the response on screen is compared with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum With {
    First,
    Previous,
    All,
}

impl With {
    const EACH: [(With, &str); 3] = [
        (With::First, "First response of the tab"),
        (With::Previous, "Previous response"),
        (With::All, "All other responses of the tab"),
    ];
}

/// The other responses, and how many were left out.
pub struct Asked<B> {
    pub others: Vec<B>,
    pub left_out: usize,
}

/// Which of a tab's responses to compare with. `have` is for each entry of
/// its history whether it has a response, `own` the entry on screen, or None
/// for a response that is not in the history yet. The first of the numbers
/// is the nearest.
pub fn others(with: With, have: &[bool], own: Option<usize>) -> Vec<usize> {
    let at = own.unwrap_or(have.len());
    let earlier = || (0..at.min(have.len())).filter(|n| have[*n]);
    match with {
        With::First => earlier().take(1).collect(),
        With::Previous => earlier().next_back().into_iter().collect(),
        With::All => {
            let mut all: Vec<usize> = (0..have.len())
                .filter(|n| have[*n] && Some(*n) != own)
                .collect();
            all.sort_by_key(|n| n.abs_diff(at));
            all
        }
    }
}

#[derive(Default)]
pub struct Found {
    marks: Vec<(Against, String)>,
    /// Per line of the view: byte ranges into it and which mark it is.
    lines: Vec<Vec<(usize, usize, usize)>>,
    others: usize,
    left_out: usize,
    capped: bool,
}

/// How a mark is painted: behind the text, and the text.
pub type Paint = (Option<Color32>, Color32);

fn paint(kind: Against) -> Paint {
    let on = |kind| (Some(compare_view::background(kind)), Color32::BLACK);
    match kind {
        Against::Modified => on(Kind::Modified),
        Against::Added => on(Kind::Added),
        Against::Deleted => on(Kind::Deleted),
        Against::Varies => (None, theme::ink_faint()),
    }
}

impl Found {
    /// The marks of a line: from, to, and how.
    pub fn marks(&self, line: usize) -> impl Iterator<Item = (usize, usize, Paint)> {
        let here = self.lines.get(line).into_iter().flatten();
        here.map(|&(start, end, mark)| (start, end, paint(self.marks[mark].0)))
    }

    fn count(&self, kind: Against) -> usize {
        self.marks.iter().filter(|(k, _)| *k == kind).count()
    }

    /// "the first response"
    fn name(&self, with: With) -> String {
        match with {
            With::First => "the first response".into(),
            With::Previous => "the previous response".into(),
            With::All if self.others == 1 => "the other response".into(),
            With::All => format!("the other {} responses", self.others),
        }
    }

    /// What the button's tooltip says.
    fn summary(&self, with: With) -> Vec<String> {
        if self.others == 0 {
            return vec![match with {
                With::All => "The tab has no other response.".into(),
                _ => "The tab has no earlier response.".into(),
            }];
        }
        let name = self.name(with);
        let mut out = Vec::new();
        for (kind, what) in [
            (Against::Modified, "changed"),
            (Against::Added, "only here"),
            (Against::Deleted, "missing here"),
            (Against::Varies, "greyed out, because they vary"),
        ] {
            match self.count(kind) {
                0 => {}
                n => out.push(format!("{n} {what}")),
            }
        }
        out.insert(
            0,
            match out.len() {
                0 => format!("The same as {name}, in this view"),
                _ => format!("Compared with {name}:"),
            },
        );
        if self.left_out > 0 {
            out.push(format!(
                "{} responses further away are left out",
                self.left_out
            ));
        }
        if self.capped {
            out.push("Too different to compare exactly: the marks are approximate".into());
        }
        out
    }

    /// What the tooltip of the mark at `byte` of `line` says.
    fn says(&self, with: With, line: usize, byte: usize) -> Option<String> {
        let here = self.lines.get(line)?.iter();
        let at = here
            .filter(|(start, end, _)| (*start..*end).contains(&byte))
            .map(|(_, _, mark)| *mark)
            .next()?;
        let (kind, other) = &self.marks[at];
        let name = self.name(with);
        let mut shown: String = other.chars().take(MAX_SHOWN).collect();
        if shown.len() < other.len() {
            shown.push_str("...");
        }
        Some(match kind {
            Against::Modified => format!("In {name}:\n{shown}"),
            Against::Added => format!("Not in {name}"),
            Against::Deleted => format!("Only in {name}:\n{shown}"),
            Against::Varies => "Varies between the responses of the tab".into(),
        })
    }
}

/// Compare the `lines` on screen with the others, as `read` makes the same
/// view of them.
fn find<K, B>(
    asked: &Asked<B>,
    lines: &[(K, String)],
    read: &dyn Fn(&B) -> Text,
    stop: &Stop,
) -> Found {
    let here = Text::of(lines);
    let others = asked.others.iter().map(|other| read(other).all);
    let stopped = || stop.is_set();
    let made = compare::mark_against(&here.all, others, compare::DIFF_BUDGET, &stopped);
    let mut found = Found {
        lines: vec![Vec::new(); here.lines()],
        others: asked.others.len(),
        left_out: asked.left_out,
        capped: made.capped,
        ..Found::default()
    };
    for (n, mark) in made.marks.into_iter().enumerate() {
        if n < MAX_MARKS {
            if mark.range.is_empty() {
                if let Some((line, start, end)) = here.beside(mark.range.start) {
                    found.lines[line].push((start, end, n));
                }
            } else {
                here.in_lines(mark.range.start, mark.range.end, |line, start, end| {
                    found.lines[line].push((start, end, n));
                });
            }
        }
        found.marks.push((mark.kind, mark.other));
    }
    found
}

/// The button's state in a pane whose other responses are `B`s.
pub struct Slot<B> {
    pub with: Option<With>,
    job: Job<Asked<B>, Found>,
}

impl<B> Default for Slot<B> {
    fn default() -> Self {
        Slot {
            with: None,
            job: Job::default(),
        }
    }
}

/// A copy of a pane has the button as it was, and compares for itself.
impl<B> Clone for Slot<B> {
    fn clone(&self) -> Self {
        Slot {
            with: self.with,
            job: Job::default(),
        }
    }
}

impl<B> std::fmt::Debug for Slot<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Slot").field("with", &self.with).finish()
    }
}

impl<B: AsRef<[u8]> + Send + Sync + 'static> Slot<B> {
    /// Offer the button for the message shown next; see [`Job::offer`].
    pub fn offer(&mut self, key: impl FnOnce() -> String, asked: impl FnOnce(With) -> Asked<B>) {
        let with = self.with;
        self.job.offer(
            with.is_some(),
            || format!("{with:?}|{}", key()),
            || match with {
                Some(with) => asked(with),
                None => Asked {
                    others: Vec::new(),
                    left_out: 0,
                },
            },
        );
    }

    /// Offer the button for a response that is still coming in, which is not
    /// compared before it is complete: each part of it would start over.
    pub fn offer_later(&mut self) {
        self.job.offer_later();
    }

    pub fn take_offer(&mut self) -> bool {
        self.job.take_offer()
    }

    /// The comparison for the `lines` on screen, which `view` names and
    /// `read` makes of another response; `None` while it runs.
    pub fn found<K: Send + Sync + 'static>(
        &mut self,
        ctx: &egui::Context,
        view: &str,
        lines: &Lines<K>,
        read: impl Fn(&[u8]) -> Vec<(K, String)> + Send + 'static,
    ) -> Option<Arc<Found>> {
        self.with?;
        let mine = lines.clone();
        let bytes = |asked: &Asked<B>| -> usize {
            let shown: usize = lines.iter().map(|(_, line)| line.len()).sum();
            let others = asked.others.iter().map(|other| other.as_ref().len());
            // As if that much more were read.
            (shown + others.sum::<usize>()) * (pane_job::FRAME_BYTES / FRAME_BYTES)
        };
        self.job
            .get(ctx, "response-diff", view, bytes, move |asked, stop| {
                find(asked, &mine, &|other| Text::of(&read(other.as_ref())), stop)
            })
    }

    /// What the button's tooltip says, once the comparison is done.
    pub fn shown(&self) -> Option<Vec<String>> {
        Some(self.job.done()?.summary(self.with?))
    }

    pub fn button(&mut self, ui: &mut Ui) {
        let icon = RichText::new(theme::icon::GIT_DIFF).size(13.0);
        // Without a frame while it is off, as the toggles beside it.
        let button = egui::Button::new(icon)
            .selected(self.with.is_some())
            .frame_when_inactive(self.with.is_some());
        let (button, _) = egui::menu::MenuButton::from_button(button).ui(ui, |ui| {
            ui.label(RichText::new("Compare this response with").strong());
            for (with, label) in With::EACH {
                ui.radio_value(&mut self.with, Some(with), label);
            }
            ui.radio_value(&mut self.with, None, "Nothing");
        });
        button.widget_info(|| {
            let on = self.with.is_some();
            egui::WidgetInfo::selected(egui::Role::Button, true, on, "Compare responses")
        });
        button.on_hover_ui(|ui| {
            ui.label(
                "Compare: mark what differs from other responses of the tab, in Pretty and Raw",
            );
            if self.with.is_none() {
                return;
            }
            ui.separator();
            match self.shown() {
                Some(lines) => lines.into_iter().for_each(|line| {
                    ui.label(line);
                }),
                None if !self.job.is_asked() => {
                    ui.label("The response is compared when it is complete.");
                }
                None => {
                    ui.label("Comparing...");
                }
            }
        });
    }

    /// The tooltip of the mark at `byte` of `line`, if there is one.
    pub fn tooltip(&self, ui: &Ui, view: &egui::Response, line: usize, byte: usize) -> bool {
        let says = |found: Arc<Found>| found.says(self.with?, line, byte);
        let Some(says) = self.job.done().and_then(says) else {
            return false;
        };
        let anchor = egui::PopupAnchor::Pointer;
        egui::Tooltip::always_open(ui.ctx().clone(), view.layer_id, view.id, anchor)
            .show(|ui| ui.label(says));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_other_side_is_the_first_the_previous_or_all() {
        let have = [false, true, true, false, true, true];
        let at = |with, own| others(with, &have, own);
        assert_eq!(at(With::First, Some(4)), [1]);
        assert_eq!(at(With::Previous, Some(4)), [2]);
        assert_eq!(at(With::All, Some(4)), [5, 2, 1]);
        assert!(at(With::First, Some(1)).is_empty());
        assert!(at(With::Previous, Some(1)).is_empty());
        // One that streams in comes after all of them.
        assert_eq!(at(With::Previous, None), [5]);
        assert_eq!(at(With::All, None).len(), 4);
        assert!(others(With::All, &[], None).is_empty());
    }

    fn lines(text: &str) -> Vec<((), String)> {
        text.split('\n')
            .map(|line| ((), line.to_string()))
            .collect()
    }

    fn found(here: &str, others: &[&str]) -> Found {
        let asked = Asked {
            others: others.iter().map(|o| o.to_string()).collect(),
            left_out: 0,
        };
        let read = |other: &String| Text::of(&lines(other));
        find(&asked, &lines(here), &read, &Stop::default())
    }

    #[test]
    fn differences_are_marked_in_their_lines() {
        let here = "HTTP/1.1 200 OK\nX: 1\n\nrole=admin\nnew";
        let made = found(here, &["HTTP/1.1 403 OK\nX: 1\nY: 2\n\nrole=user"]);
        let at = |line: usize| -> Vec<(usize, usize)> {
            made.marks(line).map(|(a, b, _)| (a, b)).collect()
        };
        assert_eq!(at(0), [(9, 12)]);
        assert_eq!(at(3), [(5, 10)]);
        assert_eq!(at(4), [(0, 3)]);
        let says = |line, byte| made.says(With::First, line, byte);
        assert_eq!(says(0, 10).as_deref(), Some("In the first response:\n403"));
        assert_eq!(says(0, 0), None);
        let summary = made.summary(With::Previous);
        assert_eq!(summary[0], "Compared with the previous response:");
        assert!(
            summary.contains(&"1 missing here".to_string()),
            "{summary:?}"
        );
    }

    /// However small the response on screen is, a large other one is compared
    /// on a worker.
    #[test]
    fn a_large_other_response_does_not_hold_up_the_frame() {
        let ctx = egui::Context::default();
        let mut slot = Slot::<String> {
            with: Some(With::First),
            ..Slot::default()
        };
        let mine: Lines<()> = Arc::new(lines("small"));
        let offer = |slot: &mut Slot<String>, other: String| {
            let key = other.len().to_string();
            let others = vec![other];
            slot.offer(
                || key,
                |_| Asked {
                    others,
                    left_out: 0,
                },
            );
            slot.found(&ctx, "raw", &mine, |other| {
                lines(&String::from_utf8_lossy(other))
            })
        };
        assert!(offer(&mut slot, "smaller".into()).is_some(), "at once");
        let large = "word ".repeat(FRAME_BYTES);
        assert!(offer(&mut slot, large.clone()).is_none(), "on a worker");
        let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while offer(&mut slot, large.clone()).is_none() {
            assert!(std::time::Instant::now() < end, "it never ended");
            std::thread::yield_now();
        }
        // While one comes in there is no comparison, and none is started.
        slot.offer_later();
        assert!(slot.take_offer() && slot.shown().is_none());
        let none = slot.found(&ctx, "raw", &mine, |_| unreachable!("not asked"));
        assert!(none.is_none());
    }

    #[test]
    fn what_varies_is_greyed_and_not_marked() {
        let made = found("d=4 role=admin", &["d=1 role=user", "d=2 role=user"]);
        let marks: Vec<_> = made.marks(0).collect();
        assert_eq!(marks.len(), 2);
        assert_eq!((marks[0].0, marks[0].2.0), (2, None));
        assert!(marks[1].0 == 9 && marks[1].2.0.is_some());
        assert_eq!(
            made.summary(With::All),
            [
                "Compared with the other 2 responses:",
                "1 changed",
                "1 greyed out, because they vary"
            ]
        );
        let same = found("a", &["a"]);
        assert_eq!(
            same.summary(With::First),
            ["The same as the first response, in this view"]
        );
        assert_eq!(
            found("a", &[]).summary(With::First),
            ["The tab has no earlier response."]
        );
    }
}
