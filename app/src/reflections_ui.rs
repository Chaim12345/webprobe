//! Repeater's "Reflections" button (#2101): marks in the response pane where
//! the values of the request's parameters, and the text selected in the
//! request, come back. What is looked for, and how, is
//! `webprobe_core::reflection`.

use crate::background_view::{Build, FRAME_ROWS, Stop};
use crate::{net, theme};
use eframe::egui::{self, RichText, Ui};
use std::sync::Arc;
use webprobe_core::reflection::{self, MAX_MATCHES, MIN_VALUE_CHARS};

/// Bytes of the messages that are searched within a frame; for more there is
/// a worker.
const FRAME_BYTES: usize = 64 * 1024;

/// Marks drawn in one response, so that a value that is all over a long line
/// does not slow the frames down. All matches are counted.
const MAX_MARKS: usize = 5_000;

/// What the button takes of a pane's row of tabs, with the gap beside it.
pub const BUTTON_ROOM: f32 = 40.0;

/// Values a tooltip names, of each group.
const MAX_NAMED: usize = 20;

/// The lines of a view, each with what kind of line it is.
pub type Lines<K> = Arc<Vec<(K, String)>>;

/// The exchange on screen.
pub struct Asked {
    /// The request as it was typed.
    pub request: String,
    /// The one that was sent for the response, when it is known.
    pub wire: Option<String>,
    pub selected: Option<String>,
    pub response: net::TabResponse,
    /// The response's bytes as the pane shows them.
    pub read: fn(&[u8]) -> String,
}

/// The search of one response in one view.
#[derive(Default)]
pub struct Found {
    /// Each value's label and how often it is in the whole response.
    values: Vec<(String, usize)>,
    too_short: Vec<String>,
    /// Per line of the view: byte ranges into it and which value it is.
    lines: Vec<Vec<(usize, usize, usize)>>,
}

impl Found {
    pub fn marks(&self, line: usize) -> &[(usize, usize, usize)] {
        self.lines.get(line).map_or(&[], Vec::as_slice)
    }

    /// The values whose mark is at `byte` of `line`.
    fn at(&self, line: usize, byte: usize) -> Vec<usize> {
        let here = self.marks(line).iter();
        let mut values: Vec<usize> = here
            .filter(|(start, end, _)| (*start..*end).contains(&byte))
            .map(|(_, _, value)| *value)
            .collect();
        values.sort_unstable();
        values.dedup();
        values
    }

    fn count(&self, value: usize) -> String {
        let (label, n) = &self.values[value];
        match *n {
            1 => format!("{label}: 1 match"),
            n if n >= MAX_MATCHES => format!("{label}: {n} matches or more"),
            n => format!("{label}: {n} matches"),
        }
    }

    fn missing(&self) -> Vec<&str> {
        let none = self.values.iter().filter(|(_, n)| *n == 0);
        none.map(|(label, _)| label.as_str()).collect()
    }

    fn missing_line(&self) -> Option<String> {
        let missing = self.missing();
        (!missing.is_empty()).then(|| format!("Not reflected: {}", named(&missing)))
    }

    /// What the button's tooltip says.
    fn summary(&self) -> Vec<String> {
        if self.values.is_empty() && self.too_short.is_empty() {
            return vec!["The request has no parameters with a value.".into()];
        }
        let hits: Vec<usize> = (0..self.values.len())
            .filter(|i| self.values[*i].1 > 0)
            .collect();
        let mut out: Vec<String> = hits
            .iter()
            .take(MAX_NAMED)
            .map(|i| self.count(*i))
            .collect();
        if hits.len() > MAX_NAMED {
            out.push(format!("and {} more", hits.len() - MAX_NAMED));
        }
        out.extend(self.missing_line());
        if !self.too_short.is_empty() {
            let short: Vec<&str> = self.too_short.iter().map(String::as_str).collect();
            out.push(format!(
                "Not looked for, shorter than {MIN_VALUE_CHARS} characters: {}",
                named(&short)
            ));
        }
        out
    }
}

/// The first of `names`, and how many more there are.
fn named(names: &[&str]) -> String {
    let more = names.len().saturating_sub(MAX_NAMED);
    let list = names[..names.len() - more].join(", ");
    match more {
        0 => list,
        n => format!("{list} and {n} more"),
    }
}

/// Look for what `asked` sent: counted in the whole response, and marked in
/// the `lines` of the view, whatever Pretty made of them.
fn find<K>(asked: &Asked, lines: Option<&Lines<K>>, stop: &Stop) -> Found {
    let stopped = || stop.is_set();
    let selected = asked.selected.as_deref();
    let looked_for = reflection::probes(&asked.request, asked.wire.as_deref(), selected);
    let whole = (asked.read)(&asked.response).replace("\r\n", "\n");
    let mut shown = String::new();
    let mut starts = Vec::new();
    for (_, line) in lines.iter().flat_map(|lines| lines.iter()) {
        starts.push(shown.len());
        shown.push_str(line);
        shown.push('\n');
    }
    let mut found = Found {
        lines: vec![Vec::new(); starts.len()],
        too_short: looked_for.too_short,
        ..Found::default()
    };
    let mut left = MAX_MARKS;
    for (value, probe) in looked_for.probes.into_iter().enumerate() {
        if stopped() {
            break;
        }
        let count = probe.find(&whole, &stopped).len();
        for (start, end) in probe.find(&shown, &stopped).into_iter().take(left) {
            left -= 1;
            // A value of several lines has a mark in each.
            let mut line = starts.partition_point(|s| *s <= start) - 1;
            while line < starts.len() && starts[line] < end {
                let from = starts[line];
                // Without the line end that was put after it.
                let len = starts.get(line + 1).map_or(shown.len(), |s| *s) - from - 1;
                let (a, b) = (start.max(from) - from, (end - from).min(len));
                if a < b {
                    found.lines[line].push((a, b, value));
                }
                line += 1;
            }
        }
        found.values.push((probe.label, count));
    }
    found
}

/// The button's state in a pane.
#[derive(Default)]
pub struct Slot {
    offered: bool,
    pub on: bool,
    asked: Option<(String, Arc<Asked>)>,
    /// Of `asked`, in the view the key names.
    found: Option<(String, Arc<Found>)>,
    build: Build<Found>,
}

/// A copy of a pane has the button as it was, and searches for itself.
impl Clone for Slot {
    fn clone(&self) -> Self {
        Slot {
            on: self.on,
            ..Slot::default()
        }
    }
}

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Slot").field("on", &self.on).finish()
    }
}

impl Slot {
    /// Offer the button for the message shown next. `key` names the exchange
    /// and the selection; `asked` is only called for another one, and neither
    /// while the button is off.
    pub fn offer(&mut self, key: impl FnOnce() -> String, asked: impl FnOnce() -> Asked) {
        self.offered = true;
        if !self.on {
            self.forget();
            return;
        }
        let key = key();
        if self.asked.as_ref().is_none_or(|(k, _)| *k != key) {
            self.asked = Some((key, Arc::new(asked())));
        }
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

    /// The search for the `lines` on screen (`None`: a view without text),
    /// which `view` names; `None` while it runs.
    pub fn found<K: Send + Sync + 'static>(
        &mut self,
        ctx: &egui::Context,
        view: &str,
        lines: Option<&Lines<K>>,
    ) -> Option<Arc<Found>> {
        let (key, asked) = self.asked.as_ref().filter(|_| self.on)?;
        let key = format!("{view}|{key}");
        if self.found.as_ref().is_none_or(|(k, _)| *k != key) {
            self.found = None;
            let bytes = asked.response.len() + asked.request.len();
            let rows = if bytes > FRAME_BYTES {
                FRAME_ROWS + 1
            } else {
                0
            };
            let (asked, lines) = (asked.clone(), lines.cloned());
            let make = move |stop: &Stop| find(&asked, lines.as_ref(), stop);
            let found = self.build.get(ctx, "reflections", &key, rows, make)?;
            self.found = Some((key, Arc::new(found)));
        }
        self.found.as_ref().map(|(_, found)| found.clone())
    }

    /// What the button's tooltip says, once the search is done.
    #[cfg(test)]
    pub fn shown(&self) -> Option<Vec<String>> {
        self.found.as_ref().map(|(_, found)| found.summary())
    }

    pub fn button(&mut self, ui: &mut Ui) {
        let icon = RichText::new(theme::icon::FLIP_HORIZONTAL).size(13.0);
        let button = ui.toggle_value(&mut self.on, icon);
        button.widget_info(|| {
            egui::WidgetInfo::selected(egui::Role::Button, true, self.on, "Reflections")
        });
        button.on_hover_ui(|ui| {
            ui.label("Reflections: mark where the values of the request's parameters, and the text selected in the request, are in the response");
            if !self.on {
                return;
            }
            ui.separator();
            match &self.found {
                Some((_, found)) => {
                    for line in found.summary() {
                        ui.label(line);
                    }
                }
                None => {
                    ui.label("Searching...");
                }
            }
        });
    }
}

/// The tooltip of the mark at `byte` of `line`, if there is one: how often
/// its value is in the response, and which values are not.
pub fn tooltip(ui: &Ui, view: &egui::Response, found: &Found, line: usize, byte: usize) -> bool {
    let values = found.at(line, byte);
    if values.is_empty() {
        return false;
    }
    let anchor = egui::PopupAnchor::Pointer;
    let _window = theme::as_window();
    egui::Tooltip::always_open(ui.ctx().clone(), view.layer_id, view.id, anchor).show(|ui| {
        for value in values {
            ui.label(found.count(value));
        }
        if let Some(missing) = found.missing_line() {
            ui.label(RichText::new(missing).size(11.5).color(theme::ink_faint()));
        }
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(request: &str, response: &str) -> Asked {
        Asked {
            request: request.into(),
            wire: None,
            selected: None,
            response: response.as_bytes().to_vec().into(),
            read: |bytes| String::from_utf8_lossy(bytes).into_owned(),
        }
    }

    /// The lines of a view, with Pretty's changes to a JSON body.
    fn lines_of(page: &str, pretty: bool) -> Lines<()> {
        let (head, body) = page.split_once("\r\n\r\n").unwrap();
        let nicer = crate::pretty::body(Some("application/json"), body).filter(|_| pretty);
        let shown = format!("{head}\n\n{}", nicer.as_deref().unwrap_or(body));
        Arc::new(shown.lines().map(|line| ((), line.to_string())).collect())
    }

    /// A view without lines.
    const NO_LINES: Option<&Lines<()>> = None;

    fn marked(found: &Found, lines: &Lines<()>) -> Vec<String> {
        let mut out = Vec::new();
        for (i, (_, line)) in lines.iter().enumerate() {
            out.extend(
                found
                    .marks(i)
                    .iter()
                    .map(|(a, b, _)| line[*a..*b].to_string()),
            );
        }
        out
    }

    const REQUEST: &str =
        "GET /?name=alice&role=admin&n=1 HTTP/1.1\r\nHost: a.test\r\nCookie: sid=a%0D%0Ab1\r\n\r\n";

    #[test]
    fn marks_follow_the_lines_of_the_view() {
        let page = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Name: alice\r\n\r\n{\"hi\":\"alice\",\"list\":[\"alice\"]}";
        let asked = asked(REQUEST, page);
        for pretty in [false, true] {
            let lines = lines_of(page, pretty);
            let found = find(&asked, Some(&lines), &Stop::default());
            assert_eq!(marked(&found, &lines), ["alice"; 3], "pretty: {pretty}");
            let summary = found.summary();
            assert_eq!(summary[0], "name (URL): 3 matches");
            assert_eq!(summary[1], "Not reflected: role (URL), sid (cookie)");
            assert_eq!(
                summary[2],
                "Not looked for, shorter than 3 characters: n (URL)"
            );
        }
        // Hex has no lines; the count is the same.
        let found = find(&asked, NO_LINES, &Stop::default());
        assert_eq!(found.values[0].1, 3);
    }

    #[test]
    fn a_value_of_two_lines_is_marked_in_both() {
        let page = "HTTP/1.1 200 OK\r\n\r\nx a\r\nb1 y";
        let lines = lines_of(page, false);
        let found = find(&asked(REQUEST, page), Some(&lines), &Stop::default());
        assert_eq!(marked(&found, &lines), ["a", "b1"]);
        let last = lines.len() - 1;
        assert_eq!(found.at(last, 0), found.at(last - 1, 2));
        assert!(found.at(last, 3).is_empty());
    }

    #[test]
    fn many_marks_are_counted_and_not_all_drawn() {
        let page = format!("HTTP/1.1 200 OK\r\n\r\n{}", "alice ".repeat(MAX_MARKS + 9));
        let lines = lines_of(&page, false);
        let found = find(&asked(REQUEST, &page), Some(&lines), &Stop::default());
        assert_eq!(found.values[0].1, MAX_MARKS + 9);
        assert_eq!(marked(&found, &lines).len(), MAX_MARKS);
    }

    /// A large response is searched on a worker, the button's state says so,
    /// and another selection asks again.
    #[test]
    fn a_large_response_does_not_hold_up_the_frame() {
        let ctx = egui::Context::default();
        let page = format!("HTTP/1.1 200 OK\r\n\r\nalice{}", "x".repeat(FRAME_BYTES));
        let mut slot = Slot::default();
        slot.offer(|| unreachable!("off"), || unreachable!("off"));
        assert!(slot.found(&ctx, "raw", NO_LINES).is_none());
        slot.on = true;
        slot.offer(|| "1".into(), || asked(REQUEST, &page));
        assert!(slot.found(&ctx, "raw", NO_LINES).is_none(), "on a worker");
        let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let found = loop {
            if let Some(found) = slot.found(&ctx, "raw", NO_LINES) {
                break found;
            }
            assert!(std::time::Instant::now() < end, "it never ended");
            std::thread::yield_now();
        };
        assert_eq!(found.values[0], ("name (URL)".into(), 1));
        slot.offer(|| "1".into(), || unreachable!("the same exchange"));
        slot.offer(
            || "2".into(),
            || Asked {
                selected: Some("OK".into()),
                ..asked(REQUEST, "HTTP/1.1 200 OK\r\n\r\n")
            },
        );
        let found = slot.found(&ctx, "raw", NO_LINES).expect("small");
        assert_eq!(found.values[0], ("Selected text".into(), 1));
        assert!(slot.take_offer() && !slot.take_offer());
        assert!(slot.found(&ctx, "raw", NO_LINES).is_none(), "forgotten");
    }
}
