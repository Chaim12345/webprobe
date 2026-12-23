//! Send, Cancel and the response view. The send, with the scripts around it,
//! runs on a worker thread.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError, channel};

use eframe::egui::{self, RichText, Ui};
use webprobe_core::api_client::{self as engine, CancelToken, HandSend, Prepared};
use webprobe_core::net;

use crate::{feedback, msgpane, theme, util};

use super::scripts::{self, Report};
use super::tabs::RequestTab;

/// How many sends a tab remembers.
pub const HISTORY_MAX: usize = 20;
/// The bytes of messages a tab's history holds at most. The newest send is
/// kept whatever its size.
const HISTORY_BYTES: usize = 32 << 20;
const VIEWS: [&str; 5] = ["Body", "Headers", "Raw", "Request", "History"];
/// The tab after those, named by the report.
const TESTS: usize = 5;
const REQUEST: usize = 3;
const HISTORY: usize = 4;

/// Reads the files the user named or allowed, and no other.
pub fn reader(allowed: &BTreeSet<String>) -> impl Fn(&str) -> std::io::Result<Vec<u8>> {
    |path: &str| {
        if allowed.contains(path) {
            std::fs::read(path)
        } else {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        }
    }
}

/// A response, taken apart once, on the worker.
pub struct Response {
    /// "200 OK".
    pub status: String,
    pub code: u16,
    pub time_ms: u64,
    pub size: usize,
    /// The decoded body after an empty head, which is how the message pane
    /// is given a body alone.
    body: Vec<u8>,
    headers: Vec<u8>,
    raw: Vec<u8>,
}

#[cfg(test)]
impl Response {
    /// The decoded body as the Body view is given it.
    pub(crate) fn body_bytes(&self) -> &[u8] {
        &self.body
    }
}

enum Outcome {
    Response(Box<Response>),
    Failed(String, Option<u64>),
}

/// What the worker says.
enum Message {
    /// The exchange, with the bytes sent where only the worker knows them.
    Answer(Outcome, Option<Arc<Vec<u8>>>),
    /// What the scripts did; the last word of a send that runs them.
    Report(Arc<Report>),
}

/// A send that is going.
struct Pending {
    rx: Receiver<Message>,
    request: Arc<Vec<u8>>,
    /// Stops the scripts, when there are some.
    stop: Option<Arc<CancelToken>>,
    /// The exchange is in: only post-response scripts still run.
    answered: bool,
}

/// One send, as the tab's history keeps it.
pub struct Sent {
    /// Numbers a tab's sends from 1.
    pub serial: usize,
    request: Arc<Vec<u8>>,
    response: Option<Arc<Response>>,
    error: Option<String>,
    report: Option<Arc<Report>>,
    /// The row's cells, made once.
    pub status: String,
    pub time: String,
    pub size: String,
}

impl Sent {
    fn held(&self) -> usize {
        self.request.len()
            + self
                .response
                .as_ref()
                .map_or(0, |r| r.raw.len() + r.body.len() + r.headers.len())
            + self.report.as_ref().map_or(0, |r| r.bytes)
    }
}

fn outcome(response: Option<Vec<u8>>, error: Option<String>, time_ms: u64) -> Outcome {
    let Some(raw) = response.filter(|r| !r.is_empty()) else {
        let why = error.unwrap_or_else(|| "no response".into());
        return Outcome::Failed(why, Some(time_ms));
    };
    let parts = util::parse_http(&raw);
    let status = parts
        .first
        .split_once(' ')
        .map_or(parts.first.as_str(), |(_, s)| s)
        .trim()
        .to_string();
    let code = status
        .split(' ')
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut body = b"\r\n\r\n".to_vec();
    body.extend(engine::decoded_body(&raw));
    Outcome::Response(Box::new(Response {
        status,
        code,
        time_ms,
        size: raw.len(),
        body,
        headers: raw[..parts.head_len.min(raw.len())].to_vec(),
        raw,
    }))
}

/// A tab's sends and what came back.
#[derive(Default)]
pub struct SendState {
    pending: Option<Pending>,
    /// What the scripts of the send on screen did.
    pub report: Option<Arc<Report>>,
    /// The response on screen.
    pub response: Option<Arc<Response>>,
    /// Why there is no response.
    pub error: Option<String>,
    /// The request on screen, as it went out.
    request: Arc<Vec<u8>>,
    /// The serial of the send on screen.
    pub shown: usize,
    /// The last sends, oldest first.
    pub history: VecDeque<Sent>,
    sends: usize,
    /// Body, Headers, Raw, Request, History, Tests.
    pub sub: usize,
    panes: [msgpane::PaneState; 4],
}

impl SendState {
    /// Put a report on screen, for the frame guard.
    #[cfg(test)]
    pub(crate) fn show_report(&mut self, report: engine::HandReport) {
        self.report = Some(Arc::new(Report::new(report)));
        self.sub = TESTS;
    }

    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }

    /// The response is in and its scripts still run.
    pub fn scripts_running(&self) -> bool {
        self.pending.as_ref().is_some_and(|p| p.answered)
    }

    /// Stop waiting: a late answer goes nowhere. After the answer, stop the
    /// scripts and wait for their report.
    pub fn cancel(&mut self) {
        let Some(pending) = &self.pending else { return };
        if let Some(stop) = &pending.stop {
            stop.cancel();
        }
        if pending.answered {
            return;
        }
        if let Some(pending) = self.pending.take() {
            self.finish(
                pending.request,
                Outcome::Failed("Request cancelled".into(), None),
            );
            if pending.stop.is_some() {
                self.reported(Arc::new(Report::cancelled()));
            }
        }
    }

    fn begin(
        &mut self,
        request: Arc<Vec<u8>>,
        stop: Option<Arc<CancelToken>>,
    ) -> std::sync::mpsc::Sender<Message> {
        let (tx, rx) = channel();
        self.pending = Some(Pending {
            rx,
            request,
            stop,
            answered: false,
        });
        self.response = None;
        self.error = None;
        self.report = None;
        tx
    }

    pub fn start(&mut self, shared: &Arc<net::Shared>, request: Prepared) {
        let tx = self.begin(Arc::new(request.raw.clone()), None);
        let shared = shared.clone();
        webprobe_core::util::spawn_contained("api-send", move || {
            let (up, time_ms) = engine::send(&shared, &request);
            // Nobody listens after a Cancel.
            let _ = tx.send(Message::Answer(outcome(up.resp, up.error, time_ms), None));
            shared.wake();
        });
    }

    /// The same with the scripts around it, all on the worker.
    pub fn start_scripted(&mut self, shared: &Arc<net::Shared>, job: HandSend) {
        let tx = self.begin(Arc::default(), Some(job.stop.clone()));
        let shared = shared.clone();
        webprobe_core::util::spawn_contained("api-send", move || {
            let report = engine::send_by_hand(&shared, &job, &mut |sent, reply| {
                if !sent.missing.is_empty() {
                    warn_missing(&sent.missing);
                }
                let outcome = outcome(reply.response.clone(), reply.error.clone(), reply.time_ms);
                let _ = tx.send(Message::Answer(outcome, Some(Arc::new(sent.raw.clone()))));
                shared.wake();
            });
            let _ = tx.send(Message::Report(Arc::new(Report::new(report))));
            shared.wake();
        });
    }

    /// Put the report with the send it belongs to, or, when nothing went
    /// out, in the response's place.
    fn reported(&mut self, report: Arc<Report>) {
        if let Some(why) = &report.not_sent {
            self.refused(why.clone());
            self.sub = TESTS;
        } else if let Some(sent) = self.history.back_mut() {
            sent.report = Some(report.clone());
            if sent.serial != self.shown {
                return;
            }
        }
        self.report = Some(report);
    }

    /// Why nothing was sent. It takes the response's place and is no send.
    fn refused(&mut self, why: String) {
        self.response = None;
        self.request = Arc::default();
        self.shown = 0;
        self.report = None;
        self.error = Some(why);
    }

    /// Keep a finished send and show it.
    fn finish(&mut self, request: Arc<Vec<u8>>, outcome: Outcome) {
        self.sends += 1;
        let (response, error, time) = match outcome {
            Outcome::Response(r) => {
                let time = Some(r.time_ms);
                (Some(Arc::new(*r)), None, time)
            }
            Outcome::Failed(why, time) => (None, Some(why), time),
        };
        let status = match (&response, &error) {
            (Some(r), _) => r.status.clone(),
            (None, why) => why.clone().unwrap_or_default(),
        };
        self.history.push_back(Sent {
            serial: self.sends,
            status,
            time: time.map_or_else(|| "-".into(), |t| format!("{t} ms")),
            size: response
                .as_ref()
                .map_or_else(|| "-".into(), |r| feedback::byte_size(r.size)),
            request,
            response,
            error,
            report: None,
        });
        let mut held: usize = self.history.iter().map(Sent::held).sum();
        while self.history.len() > HISTORY_MAX || (self.history.len() > 1 && held > HISTORY_BYTES) {
            held -= self.history.pop_front().map_or(0, |s| s.held());
        }
        self.select(self.sends);
    }

    /// Show the exchange of the send numbered `serial`.
    pub fn select(&mut self, serial: usize) {
        if let Some(sent) = self.history.iter().find(|s| s.serial == serial) {
            self.response.clone_from(&sent.response);
            self.error.clone_from(&sent.error);
            self.request.clone_from(&sent.request);
            self.report.clone_from(&sent.report);
            self.shown = serial;
        }
    }

    /// Take what the worker has said, if anything.
    pub fn poll(&mut self, ctx: &egui::Context) {
        while let Some(pending) = &mut self.pending {
            match pending.rx.try_recv() {
                Ok(Message::Answer(outcome, sent)) => {
                    let request = sent.unwrap_or_else(|| pending.request.clone());
                    if pending.stop.is_some() {
                        pending.answered = true;
                    } else {
                        self.pending = None;
                    }
                    self.finish(request, outcome);
                }
                Ok(Message::Report(report)) => {
                    self.pending = None;
                    self.reported(report);
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(100));
                    return;
                }
                Err(TryRecvError::Disconnected) => {
                    let answered = pending.answered;
                    let request = pending.request.clone();
                    self.pending = None;
                    if !answered {
                        let why = "The send stopped without an answer".into();
                        self.finish(request, Outcome::Failed(why, None));
                    }
                }
            }
        }
    }
}

/// The last sends, newest first. Choosing one shows its exchange.
fn history(send: &mut SendState, id: &str, ui: &mut Ui) {
    let mut pick = None;
    egui::ScrollArea::vertical()
        .id_salt(("api_history", id))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Grid::new(("api_history_rows", id))
                .num_columns(4)
                .striped(true)
                .show(ui, |ui| {
                    for head in ["#", "Status", "Time", "Size"] {
                        ui.label(RichText::new(head).size(12.0).color(theme::ink_dim()));
                    }
                    ui.end_row();
                    for sent in send.history.iter().rev() {
                        ui.label(sent.serial.to_string());
                        if ui
                            .selectable_label(sent.serial == send.shown, sent.status.as_str())
                            .clicked()
                        {
                            pick = Some(sent.serial);
                        }
                        ui.label(sent.time.as_str());
                        ui.label(sent.size.as_str());
                        ui.end_row();
                    }
                });
        });
    if let Some(serial) = pick {
        send.select(serial);
        send.sub = 0;
    }
}

pub fn show(tab: &mut RequestTab, ui: &mut Ui) {
    let id = tab.id.clone();
    let send = &mut tab.send;
    if send.busy() && !send.scripts_running() {
        ui.label(RichText::new("Sending...").color(theme::ink_dim()));
        return;
    }
    if send.response.is_none() && send.history.is_empty() && send.report.is_none() {
        match &send.error {
            Some(why) => ui.label(RichText::new(why.as_str()).color(theme::bad())),
            None => ui.label(RichText::new("No response yet.").color(theme::ink_dim())),
        };
        return;
    }
    ui.horizontal(|ui| {
        if let Some(r) = &send.response {
            let ink = match r.code {
                200..=299 => theme::good(),
                400.. => theme::bad(),
                _ => theme::warn(),
            };
            ui.label(RichText::new(r.status.as_str()).strong().color(ink));
            ui.label(format!("{} ms", r.time_ms));
            ui.label(feedback::byte_size(r.size));
        } else if let Some(why) = &send.error {
            ui.label(RichText::new(why.as_str()).color(theme::bad()));
        }
        if send.scripts_running() {
            ui.label(RichText::new("Post-response scripts running...").color(theme::ink_dim()));
        }
    });
    if let Some(why) = send.report.as_ref().and_then(|r| r.banner.as_deref()) {
        ui.add(egui::Label::new(RichText::new(why).color(theme::bad())).truncate());
    }
    let mut views = VIEWS.to_vec();
    views.push(send.report.as_ref().map_or("Tests", |r| r.label.as_str()));
    if let Some(sub) = msgpane::sub_tabs(ui, &views, send.sub) {
        send.sub = sub;
    }
    if send.sub == TESTS {
        match &send.report {
            Some(report) => scripts::show_report(report, &id, ui),
            None => {
                let none = if send.busy() {
                    "The scripts are running."
                } else {
                    "No script ran on this send."
                };
                ui.label(RichText::new(none).color(theme::ink_dim()));
            }
        }
        return;
    }
    if send.sub == HISTORY {
        history(send, &id, ui);
        return;
    }
    let response = send.response.as_deref();
    let shown = match send.sub {
        REQUEST => (!send.request.is_empty()).then(|| ("request", send.request.as_slice())),
        0 => response.map(|r| ("body", r.body.as_slice())),
        1 => response.map(|r| ("headers", r.headers.as_slice())),
        _ => response.map(|r| ("raw", r.raw.as_slice())),
    };
    let Some((name, bytes)) = shown else {
        return;
    };
    let pane = &mut send.panes[send.sub];
    pane.stable = Some((send.shown, bytes.len()));
    let height = ui.available_height();
    let is_response = send.sub != REQUEST;
    msgpane::message_pane(
        ui,
        &format!("api_response_{name}_{id}"),
        if is_response { "Response" } else { "Request" },
        Some(bytes),
        pane,
        is_response,
        height,
    );
}

fn warn_missing(missing: &[String]) {
    feedback::toast(
        feedback::Level::Warn,
        format!("Sent with unresolved variables: {}", missing.join(", ")),
    );
}

/// Send what the tab holds. An error in building it takes the response's
/// place.
pub fn start(tab: &mut RequestTab, shared: &Arc<net::Shared>, allowed: &BTreeSet<String>) {
    match tab.prepare(allowed) {
        Ok(request) => {
            if !request.missing.is_empty() {
                warn_missing(&request.missing);
            }
            tab.send.start(shared, request);
            let ids = [tab.id.clone()];
            engine::mark(shared, &tab.collection, &ids, engine::Reached::Sent);
        }
        Err(e) => tab.send.refused(e.to_string()),
    }
}

/// Send it with the pre-request and post-response scripts.
pub fn start_scripted(
    tab: &mut RequestTab,
    shared: &Arc<net::Shared>,
    allowed: &BTreeSet<String>,
    script_hosts: &str,
) {
    let job = HandSend {
        collection: tab.collection.clone(),
        request: tab.draft.clone(),
        allowed_files: allowed.clone(),
        script_hosts: scripts::host_list(script_hosts),
        script_time: None,
        stop: Arc::new(CancelToken::new()),
    };
    tab.send.start_scripted(shared, job);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(send: &mut SendState, request: Vec<u8>) {
        send.finish(
            Arc::new(request),
            Outcome::Failed("no answer".into(), Some(3)),
        );
    }

    #[test]
    fn the_history_keeps_the_last_twenty_sends() {
        let mut send = SendState::default();
        for i in 0..25 {
            failed(&mut send, vec![i]);
        }
        assert_eq!(send.history.len(), HISTORY_MAX);
        assert_eq!(send.history.front().unwrap().serial, 6);
        assert_eq!(send.shown, 25);
        send.select(10);
        assert_eq!(*send.request, vec![9]);
        assert_eq!(send.error.as_deref(), Some("no answer"));
        // One that has been dropped changes nothing.
        send.select(1);
        assert_eq!(send.shown, 10);
    }

    #[test]
    fn the_history_is_bounded_in_bytes_and_keeps_the_newest() {
        let mut send = SendState::default();
        failed(&mut send, vec![0; HISTORY_BYTES / 2 + 1]);
        failed(&mut send, vec![0; HISTORY_BYTES / 2 + 1]);
        assert_eq!(send.history.len(), 1);
        failed(&mut send, vec![0; HISTORY_BYTES + 1]);
        assert_eq!(send.history.len(), 1);
        assert_eq!(send.shown, 3);
    }
}
