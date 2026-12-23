//! A WebSocket or server-sent events request: connect, send the saved
//! messages and list what comes back. The connection lives on a worker
//! thread; each line is written once, when it arrives.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::time::Duration;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::api_client::{self as engine, Outgoing, StreamEvent, StreamKind};
use webprobe_core::api_workbench::resolve;
use webprobe_core::net;

use crate::theme;

use super::tabs::RequestTab;

/// Characters of one message a row shows.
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
    pub lines: Vec<String>,
    error: Option<String>,
}

/// One event as its row reads.
fn line(event: &StreamEvent) -> String {
    let cut = |text: &str| -> String {
        text.chars()
            .take(SHOWN)
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    };
    match event {
        StreamEvent::Open(status) => format!("Connected: {status}"),
        StreamEvent::Sent(text) => format!("\u{2192} {}", cut(text)),
        StreamEvent::Received { kind, data } => {
            format!(
                "\u{2190} {kind} ({}): {}",
                crate::feedback::byte_size(data.len()),
                cut(&String::from_utf8_lossy(&data[..data.len().min(SHOWN * 4)]))
            )
        }
        StreamEvent::Note(text) => text.clone(),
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
                Ok(Said::Event(e)) => self.lines.push(line(&e)),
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
pub fn connect(tab: &mut RequestTab, shared: &Arc<net::Shared>, kind: StreamKind) {
    let request = match tab.prepare(&Default::default()) {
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
    let state = &tab.stream;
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
    let height = ui.text_style_height(&egui::TextStyle::Monospace);
    egui::ScrollArea::vertical()
        .id_salt(("api_stream", tab.id.as_str()))
        .auto_shrink([false, false])
        .stick_to_bottom(true)
        .show_rows(ui, height, count, |ui, range| {
            for line in &state.lines[range] {
                ui.add(egui::Label::new(RichText::new(line.as_str()).monospace()).truncate());
            }
        });
}
