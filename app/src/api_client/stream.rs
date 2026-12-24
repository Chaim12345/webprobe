//! A WebSocket or server-sent events request: connect, send the saved
//! messages and list what comes back. The connection lives on a worker
//! thread; each line is written once, when it arrives.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::time::Duration;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::api_client::{self as engine, Outgoing, StreamEvent, StreamKind};
use webprobe_core::api_workbench::resolve;
use webprobe_core::net;

use crate::{msgpane, theme};

use super::tabs::RequestTab;

/// Characters of one message a row shows. The message itself is kept whole:
/// the engine limits what one session receives.
const SHOWN: usize = 500;

enum Said {
    Event(StreamEvent),
    Done(Option<String>),
}

struct Running {
    said: Receiver<Said>,
    out: Sender<Outgoing>,
    stop: Arc<AtomicBool>,
}

/// A closed tab ends its connection.
impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

#[derive(Default)]
pub struct StreamState {
    running: Option<Running>,
    lines: Vec<Line>,
    /// The line whose whole message is shown below the list.
    selected: Option<usize>,
    pane: msgpane::PaneState,
    error: Option<String>,
}

/// One event: its row, and the message as it was sent or received.
struct Line {
    row: String,
    message: Option<Vec<u8>>,
}

impl From<StreamEvent> for Line {
    fn from(event: StreamEvent) -> Line {
        let cut = |text: &str| -> String {
            let mut chars = text.chars();
            let clean = |c: char| if c.is_control() { ' ' } else { c };
            let mut row: String = chars.by_ref().take(SHOWN).map(clean).collect();
            if chars.next().is_some() {
                row.push('\u{2026}');
            }
            row
        };
        match event {
            StreamEvent::Open(status) => Line {
                row: format!("Connected: {status}"),
                message: None,
            },
            StreamEvent::Sent(text) => Line {
                row: format!("\u{2192} {}", cut(&text)),
                message: Some(text.into_bytes()),
            },
            StreamEvent::Received { kind, data } => {
                // More bytes than the row can show, so that a cut is seen.
                let start = String::from_utf8_lossy(&data[..data.len().min((SHOWN + 1) * 4)]);
                let size = crate::feedback::byte_size(data.len());
                Line {
                    row: format!("\u{2190} {kind} ({size}): {}", cut(&start)),
                    message: Some(data),
                }
            }
            StreamEvent::Note(text) => Line {
                row: text,
                message: None,
            },
        }
    }
}

impl StreamState {
    pub fn connected(&self) -> bool {
        self.running.is_some()
    }

    pub fn disconnect(&mut self) {
        if let Some(r) = &self.running {
            r.stop.store(true, Ordering::SeqCst);
        }
    }

    pub fn send(&self, text: String) {
        if let Some(r) = &self.running {
            // A worker that ended says so through its own channel.
            let _ = r.out.send(Outgoing::Text(text));
        }
    }

    pub fn poll(&mut self, ctx: &egui::Context) {
        let Some(r) = &self.running else { return };
        loop {
            match r.said.try_recv() {
                Ok(Said::Event(e)) => self.lines.push(e.into()),
                Ok(Said::Done(error)) => {
                    self.error = error;
                    break;
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(100));
                    return;
                }
                Err(TryRecvError::Disconnected) => break,
            }
        }
        self.running = None;
    }
}

/// Open the tab's request as the `kind` it is.
pub fn connect(
    tab: &mut RequestTab,
    shared: &Arc<net::Shared>,
    kind: StreamKind,
    allowed: &BTreeSet<String>,
) {
    let request = match tab.prepare(allowed) {
        Ok(p) => p,
        Err(e) => {
            tab.stream.error = Some(e.to_string());
            return;
        }
    };
    let (tx, said) = channel();
    let (out, outgoing) = channel::<Outgoing>();
    let stop = Arc::new(AtomicBool::new(false));
    tab.stream = StreamState {
        running: Some(Running {
            said,
            out,
            stop: stop.clone(),
        }),
        ..StreamState::default()
    };
    engine::mark(
        shared,
        &tab.collection,
        std::slice::from_ref(&tab.id),
        engine::Reached::Sent,
    );
    let shared = shared.clone();
    webprobe_core::util::spawn_contained("api-stream", move || {
        if let Some(why) = engine::scope_refusal(&shared, &request) {
            let _ = tx.send(Said::Done(Some(why)));
            shared.wake();
            return;
        }
        let allow = |p: &engine::Prepared| engine::scope_refusal(&shared, p);
        let stopped = || stop.load(Ordering::SeqCst);
        let mut on = |e: StreamEvent| {
            let _ = tx.send(Said::Event(e));
            shared.wake();
        };
        let done = match kind {
            StreamKind::WebSocket => engine::run_websocket(
                &shared,
                &request,
                &allow,
                &mut || outgoing.try_recv().ok(),
                &stopped,
                &mut on,
            ),
            StreamKind::Events => {
                engine::run_event_stream(&shared, &request, &allow, &stopped, &mut on)
            }
        };
        let _ = tx.send(Said::Done(done.err().map(|e| e.to_string())));
        shared.wake();
    });
}

/// The Messages sub-tab of a WebSocket request. True when they changed.
pub fn messages(tab: &mut RequestTab, ui: &mut Ui) -> bool {
    let mut changed = false;
    if ui.button("Add message").clicked() {
        tab.draft.messages.push(String::new());
        changed = true;
    }
    let connected = tab.stream.connected();
    let (mut delete, mut send) = (None, None);
    for (i, message) in tab.draft.messages.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            changed |= ui
                .add(
                    egui::TextEdit::multiline(message)
                        .desired_rows(1)
                        .desired_width((ui.available_width() - 110.0).max(120.0)),
                )
                .changed();
            if ui
                .add_enabled(connected, egui::Button::new("Send"))
                .clicked()
            {
                send = Some(i);
            }
            if ui.button("\u{d7}").on_hover_text("Delete").clicked() {
                delete = Some(i);
            }
        });
    }
    if let Some(i) = send {
        let text = resolve(&tab.draft.messages[i], &tab.context.vars);
        tab.stream.send(text);
    }
    if let Some(i) = delete {
        tab.draft.messages.remove(i);
        changed = true;
    }
    changed
}

/// What was sent and received, in the response's place.
pub fn show(tab: &mut RequestTab, ui: &mut Ui) {
    let state = &mut tab.stream;
    if let Some(why) = &state.error {
        ui.label(RichText::new(why.as_str()).color(theme::bad()));
    }
    let count = state.lines.len();
    ui.horizontal(|ui| {
        let what = if count == 1 { "line" } else { "lines" };
        let open = if state.connected() {
            "Connected"
        } else {
            "Not connected"
        };
        ui.label(RichText::new(format!("{open}, {count} {what}")).color(theme::ink_dim()));
    });
    let open = (state.selected)
        .and_then(|i| state.lines.get(i))
        .is_some_and(|l| l.message.is_some());
    let list_height = match open {
        true => ui.available_height() * 0.5,
        false => ui.available_height(),
    };
    let height = ui.text_style_height(&egui::TextStyle::Monospace);
    let mut pick = None;
    egui::ScrollArea::vertical()
        .id_salt(("api_stream", tab.id.as_str()))
        .auto_shrink([false, false])
        .max_height(list_height)
        .stick_to_bottom(true)
        .show_rows(ui, height, count, |ui, range| {
            for i in range {
                let line = &state.lines[i];
                let mut text = RichText::new(line.row.as_str()).monospace();
                if state.selected == Some(i) {
                    text = text.background_color(theme::selection_bg());
                }
                let label = egui::Label::new(text)
                    .truncate()
                    .sense(egui::Sense::click());
                let row = ui.add(label);
                let Some(message) = &line.message else {
                    continue;
                };
                if row.clicked() {
                    pick = Some(i);
                }
                row.context_menu(|ui| {
                    if ui.button("Copy message").clicked() {
                        let text = String::from_utf8_lossy(message).into_owned();
                        ui.ctx().copy_text(text);
                        ui.close();
                    }
                });
            }
        });
    if let Some(i) = pick {
        // A second click closes it. The Raw view: it is no HTTP message.
        state.selected = (state.selected != Some(i)).then_some(i);
        state.pane = msgpane::PaneState {
            view: 1,
            ..Default::default()
        };
    }
    let shown = state.selected.and_then(|i| state.lines.get(i));
    if let Some(message) = shown.and_then(|l| l.message.as_deref()) {
        let height = ui.available_height();
        msgpane::message_pane(
            ui,
            "api_stream_message",
            "Message",
            Some(message),
            &mut state.pane,
            true,
            height,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1881: the row is cut, the message is not.
    #[test]
    fn a_long_message_is_kept_whole() {
        let long = "\u{e9}".repeat(SHOWN + 1);
        let line = Line::from(StreamEvent::Received {
            kind: "text".into(),
            data: long.clone().into_bytes(),
        });
        assert!(line.row.ends_with('\u{2026}'), "{}", line.row);
        assert_eq!(line.message.as_deref(), Some(long.as_bytes()));
        let line = Line::from(StreamEvent::Sent("a\nb".into()));
        assert_eq!(line.row, "\u{2192} a b");
        assert_eq!(line.message.as_deref(), Some(&b"a\nb"[..]));
    }
}
