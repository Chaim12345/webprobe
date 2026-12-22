//! Send, Cancel and the response view. The send runs on a worker thread.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError, channel};

use eframe::egui::{self, RichText, Ui};
use webprobe_core::api_client::{self as engine, Prepared};
use webprobe_core::net;

use crate::{feedback, msgpane, theme, util};

use super::tabs::RequestTab;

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
    Failed(String),
}

fn outcome(up: net::Upstream, time_ms: u64) -> Outcome {
    let Some(raw) = up.resp.filter(|r| !r.is_empty()) else {
        return Outcome::Failed(up.error.unwrap_or_else(|| "no response".into()));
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

/// A tab's send and what came back.
#[derive(Default)]
pub struct SendState {
    pending: Option<Receiver<Outcome>>,
    pub response: Option<Response>,
    /// Why there is no response.
    pub error: Option<String>,
    /// Body, Headers, Raw.
    sub: usize,
    panes: [msgpane::PaneState; 3],
    /// Counts responses, so a pane knows its bytes without reading them.
    serial: usize,
}

impl SendState {
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }

    /// Stop waiting: a late answer goes nowhere.
    pub fn cancel(&mut self) {
        if self.pending.take().is_some() {
            self.error = Some("Request cancelled".into());
        }
    }

    pub fn start(&mut self, shared: &Arc<net::Shared>, request: Prepared) {
        let (tx, rx) = channel();
        self.pending = Some(rx);
        self.response = None;
        self.error = None;
        let shared = shared.clone();
        webprobe_core::util::spawn_contained("api-send", move || {
            let (up, time_ms) = engine::send(&shared, &request);
            // Nobody listens after a Cancel.
            let _ = tx.send(outcome(up, time_ms));
            shared.wake();
        });
    }

    /// Take the worker's answer, if it is there.
    pub fn poll(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.pending else { return };
        match rx.try_recv() {
            Ok(Outcome::Response(r)) => {
                self.serial += 1;
                self.response = Some(*r);
                self.pending = None;
            }
            Ok(Outcome::Failed(why)) => {
                self.error = Some(why);
                self.pending = None;
            }
            Err(TryRecvError::Empty) => {
                ctx.request_repaint_after(std::time::Duration::from_millis(100));
            }
            Err(TryRecvError::Disconnected) => {
                self.error = Some("The send stopped without an answer".into());
                self.pending = None;
            }
        }
    }
}

pub fn show(tab: &mut RequestTab, ui: &mut Ui) {
    let id = tab.id.clone();
    let send = &mut tab.send;
    if send.busy() {
        ui.label(RichText::new("Sending...").color(theme::ink_dim()));
        return;
    }
    if let Some(why) = &send.error {
        ui.label(RichText::new(why.as_str()).color(theme::bad()));
        return;
    }
    let Some(r) = &send.response else {
        ui.label(RichText::new("No response yet.").color(theme::ink_dim()));
        return;
    };
    ui.horizontal(|ui| {
        let ink = match r.code {
            200..=299 => theme::good(),
            400.. => theme::bad(),
            _ => theme::warn(),
        };
        ui.label(RichText::new(r.status.as_str()).strong().color(ink));
        ui.label(format!("{} ms", r.time_ms));
        ui.label(feedback::byte_size(r.size));
    });
    if let Some(sub) = msgpane::sub_tabs(ui, &["Body", "Headers", "Raw"], send.sub) {
        send.sub = sub;
    }
    let (name, bytes) = match send.sub {
        0 => ("body", &r.body),
        1 => ("headers", &r.headers),
        _ => ("raw", &r.raw),
    };
    let pane = &mut send.panes[send.sub];
    pane.stable = Some((send.serial, bytes.len()));
    let height = ui.available_height();
    msgpane::message_pane(
        ui,
        &format!("api_response_{name}_{id}"),
        "Response",
        Some(bytes),
        pane,
        true,
        height,
    );
}

/// Send what the tab holds. An error in building it takes the response's
/// place.
pub fn start(tab: &mut RequestTab, shared: &Arc<net::Shared>, allowed: &BTreeSet<String>) {
    match tab.prepare(allowed) {
        Ok(request) => {
            if !request.missing.is_empty() {
                feedback::toast(
                    feedback::Level::Warn,
                    format!(
                        "Sent with unresolved variables: {}",
                        request.missing.join(", ")
                    ),
                );
            }
            tab.send.start(shared, request);
            let ids = [tab.id.clone()];
            engine::mark(shared, &tab.collection, &ids, engine::Reached::Sent);
        }
        Err(e) => {
            tab.send.response = None;
            tab.send.error = Some(e.to_string());
        }
    }
}
