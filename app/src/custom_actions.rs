//! #1205: Repeater's Custom actions panel (Burp's side rail). It lists the
//! custom-action Bambdas of the library, runs one against the selected tab's
//! request and response in the Bambda runner, and shows what it logged.
use eframe::egui::{self, RichText, Ui};
use std::sync::{Arc, atomic::AtomicBool, mpsc};
use std::time::Duration;
use webprobe_core::bambda::{Exchange, Kind, Program};
use webprobe_core::bambda_library::Script;

use crate::theme;

const COMPILE_DEADLINE: Duration = Duration::from_secs(60);
const RUN_DEADLINE: Duration = Duration::from_secs(20);

/// What one run printed, or why it failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ran {
    pub action: String,
    pub result: Result<String, String>,
}

#[derive(Default)]
pub struct Panel {
    running: Option<(String, mpsc::Receiver<Ran>)>,
    pub last: Option<Ran>,
    cancelled: Arc<AtomicBool>,
}

impl Panel {
    fn poll(&mut self) {
        if let Some((_, rx)) = &self.running {
            match rx.try_recv() {
                Ok(ran) => {
                    self.last = Some(ran);
                    self.running = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => self.running = None,
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
    }

    pub fn busy(&self) -> bool {
        self.running.is_some()
    }

    /// Run `script` against `exchange` on a worker thread.
    pub fn start(&mut self, script: &Script, exchange: Exchange) {
        let (tx, rx) = mpsc::channel();
        let name = script.name.clone();
        let source = script.source.clone();
        let cancelled = Arc::clone(&self.cancelled);
        let action = name.clone();
        webprobe_core::util::spawn_named("custom-action", move || {
            let result = run(&source, exchange, cancelled);
            let _ = tx.send(Ran { action, result });
        });
        self.running = Some((name, rx));
    }
}

/// Compile and run one action on one message.
pub fn run(source: &str, exchange: Exchange, cancelled: Arc<AtomicBool>) -> Result<String, String> {
    let java = webprobe_core::jdk::java_fetching().map_err(|e| e.to_string())?;
    let api = webprobe_core::maven::montoya_jar_fetching().map_err(|e| e.to_string())?;
    let program = Program::compile_cancellable(
        &java,
        &api,
        Kind::CustomAction,
        source,
        COMPILE_DEADLINE,
        cancelled,
    )
    .map_err(|e| e.to_string())?;
    let rows = program
        .evaluate(&[exchange], RUN_DEADLINE)
        .map_err(|e| e.to_string())?;
    let row = rows.first().ok_or("the runner returned no result")?;
    webprobe_core::bambda::action_output(row).map_err(|e| e.to_string())
}

/// A tab with no target: the message as typed, its service read from the
/// Host header, and its protocol from the tab's own setting. A header that
/// names no port means the protocol's. None for an empty request.
pub fn exchange_from_text(request: &str, response: Option<&[u8]>, https: bool) -> Option<Exchange> {
    let default = if https { 443 } else { 80 };
    if request.trim().is_empty() {
        return None;
    }
    let host_line = request
        .lines()
        .skip(1)
        .take_while(|l| !l.trim().is_empty())
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("host")
                .then(|| value.trim().to_string())
        })
        .unwrap_or_default();
    let (host, port) = match host_line.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => match p.parse::<u16>() {
            Ok(port) => (h.to_string(), port),
            Err(_) => (host_line.clone(), default),
        },
        _ => (host_line.clone(), default),
    };
    Some(Exchange {
        id: 1,
        host,
        port,
        secure: https || port == 443,
        item: None,
        request: request.as_bytes().to_vec(),
        response: response.map(<[u8]>::to_vec),
    })
}

/// What the user asked for that the panel cannot do itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Intent {
    /// Open the Bambda library editor on a new custom action.
    NewAction,
    /// Read the Bambda library again.
    Reload,
}

/// The panel, in the Repeater side rail. `actions` are the library's custom
/// actions; `exchange` is the selected tab's message (None: nothing to run on).
pub fn panel(
    ui: &mut Ui,
    state: &mut Panel,
    actions: &[Script],
    exchange: Option<Exchange>,
) -> Option<Intent> {
    state.poll();
    if state.busy() {
        ui.ctx().request_repaint_after(Duration::from_millis(100));
    }
    ui.label(
        RichText::new("Custom actions")
            .strong()
            .size(13.0)
            .color(theme::ink()),
    );
    ui.add_space(4.0);
    if actions.is_empty() {
        ui.label(
            RichText::new("No custom actions yet. An action is a Bambda that runs on this tab's request and response; what it logs shows below.")
                .size(12.0)
                .color(theme::ink_dim()),
        );
    }
    let busy = state.busy();
    let mut to_run: Option<&Script> = None;
    for script in actions {
        ui.horizontal(|ui| {
            let run = ui
                .add_enabled(!busy && exchange.is_some(), egui::Button::new("Run"))
                .on_hover_text("Run this action on the selected message");
            ui.label(RichText::new(&script.name).size(12.5).color(theme::ink()));
            if run.clicked() {
                to_run = Some(script);
            }
        });
    }
    let mut intent = None;
    ui.horizontal(|ui| {
        if ui.button("New action").clicked() {
            intent = Some(Intent::NewAction);
        }
        if ui
            .button("Reload")
            .on_hover_text("Read the Bambda library again")
            .clicked()
        {
            intent = Some(Intent::Reload);
        }
    });
    if let (Some(script), Some(exchange)) = (to_run, exchange) {
        state.start(script, exchange);
    }
    ui.separator();
    if let Some((name, _)) = &state.running {
        ui.label(
            RichText::new(format!("Running {name}..."))
                .size(12.0)
                .color(theme::ink_dim()),
        );
    } else if let Some(ran) = &state.last {
        ui.label(
            RichText::new(format!("Output: {}", ran.action))
                .size(12.0)
                .strong(),
        );
        let error_ink = ui.visuals().error_fg_color;
        let (mut text, colour) = match &ran.result {
            Ok(text) if text.is_empty() => ("(no output)".to_string(), theme::ink_dim()),
            Ok(text) => (text.clone(), theme::ink()),
            Err(error) => (error.clone(), error_ink),
        };
        egui::ScrollArea::vertical()
            .id_salt("custom_action_output")
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut text)
                        .code_editor()
                        .text_color(colour)
                        .desired_width(f32::INFINITY),
                );
            });
    }
    intent
}

#[cfg(test)]
mod tests {
    use super::exchange_from_text;

    #[test]
    fn a_tab_without_target_takes_its_service_from_the_host_header() {
        let e = exchange_from_text(
            "GET /a HTTP/1.1\r\nHost: example.test:8443\r\n\r\n",
            None,
            true,
        )
        .unwrap();
        assert_eq!(
            (e.host.as_str(), e.port, e.secure),
            ("example.test", 8443, true)
        );
        let https = exchange_from_text("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n", None, true);
        assert_eq!(https.unwrap().port, 443);
        let plain = exchange_from_text(
            "GET / HTTP/1.1\nhost: example.test\n\n",
            Some(b"HTTP/1.1 200 OK\r\n\r\n"),
            false,
        )
        .unwrap();
        assert_eq!(
            (plain.host.as_str(), plain.port, plain.secure),
            ("example.test", 80, false)
        );
        assert!(plain.response.is_some());
        assert!(exchange_from_text("   ", None, false).is_none());
    }
}
