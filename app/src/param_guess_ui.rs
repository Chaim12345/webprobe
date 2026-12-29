//! "Guess parameters" on one request: the dialog opened from Proxy history
//! and Repeater, with where the names go, which list they come from and what
//! was found. The guessing is `webprobe_core::param_discovery`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use eframe::egui::{self, RichText, Ui};
use webprobe_core::param_discovery::{self as pd, ParamError, ParamHit, ParamLocation, WordList};

use crate::dialog::WindowExt as _;
use crate::feedback::{Level, toast};
use crate::net::Shared;
use crate::sync::Mutex;
use crate::theme;

/// The request cap a new dialog starts with.
const DEFAULT_MAX_REQUESTS: usize = 2_000;

/// Which list the dialog takes names from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Choice {
    #[default]
    Default,
    BuiltIn(&'static str),
    File,
}

impl Choice {
    fn label(self) -> &'static str {
        match self {
            Self::Default => "Default for the location",
            Self::BuiltIn(name) => name,
            Self::File => "From a file",
        }
    }
}

/// The request the names are added to, and the service it goes to.
#[derive(Clone)]
struct Target {
    https: bool,
    host: String,
    port: u16,
    base: Arc<[u8]>,
}

impl Target {
    fn origin(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("{scheme}://[{}]:{}", self.host, self.port)
        } else {
            format!("{scheme}://{}:{}", self.host, self.port)
        }
    }

    fn url(&self) -> String {
        format!(
            "{}{}",
            self.origin(),
            webprobe_core::param_issues::request_path(&self.base)
        )
    }
}

struct Done {
    location: ParamLocation,
    hits: Vec<ParamHit>,
    summary: String,
}

struct Job {
    stop: Arc<AtomicBool>,
    out: Arc<Mutex<Option<Result<Done, ParamError>>>>,
}

struct Dialog {
    target: Target,
    url: String,
    /// The method, when sending it many times may change something.
    unsafe_method: Option<String>,
    location: ParamLocation,
    list: Choice,
    file: String,
    max_requests: usize,
    record: bool,
    job: Option<Job>,
    result: Option<Result<Done, ParamError>>,
}

impl Drop for Dialog {
    /// Closing or replacing the dialog ends its run.
    fn drop(&mut self) {
        if let Some(job) = &self.job {
            job.stop.store(true, Ordering::SeqCst);
        }
    }
}

/// Kept in the engagement state.
#[derive(Default)]
pub struct State {
    dialog: Option<Dialog>,
}

impl State {
    /// Open the dialog on `request`, which goes to `host`:`port`.
    pub fn open_for(&mut self, https: bool, host: &str, port: u16, request: &[u8]) {
        let base: Arc<[u8]> = pd::crlf_head(request).into();
        let method = base
            .split(|b| b.is_ascii_whitespace())
            .next()
            .map(|m| String::from_utf8_lossy(m).into_owned())
            .unwrap_or_default();
        let target = Target {
            https,
            host: host.to_string(),
            port,
            base,
        };
        self.dialog = Some(Dialog {
            url: target.url(),
            target,
            unsafe_method: (!matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS"))
                .then_some(method),
            location: ParamLocation::Query,
            list: Choice::Default,
            file: String::new(),
            max_requests: DEFAULT_MAX_REQUESTS,
            record: true,
            job: None,
            result: None,
        });
    }
}

/// One run: scope check, the names, the guessing and the issues.
fn guess(
    shared: Arc<Shared>,
    target: &Target,
    location: ParamLocation,
    list: &WordList,
    max_requests: usize,
    record: bool,
    stop: &AtomicBool,
) -> Result<Done, ParamError> {
    let url = target.url();
    if !shared.scope.lock().in_scope_or_unscoped(&url) {
        return Err(ParamError(format!("{url} is out of Target scope")));
    }
    let words = pd::with_observed(&shared, &target.host, location, list.words(location)?);
    let cfg = pd::ParamConfig {
        location,
        words,
        max_requests,
        ..Default::default()
    };
    let run = pd::run_on(shared.clone(), &target.origin(), &target.base, &cfg, stop)?;
    let mut summary = webprobe_core::util::plurals(format!(
        "{} name(s) found with {} request(s)",
        run.hits.len(),
        run.sent
    ));
    if let Some(why) = &run.stopped {
        summary.push_str(&format!(". {why}"));
    }
    if record {
        let n = webprobe_core::param_issues::record(&shared, &target.host, &target.base, &run.hits);
        summary.push_str(&webprobe_core::util::plurals(format!(
            ". {n} issue(s) recorded"
        )));
    }
    Ok(Done {
        location,
        hits: run.hits,
        summary,
    })
}

fn start(shared: Arc<Shared>, d: &mut Dialog) {
    let stop = Arc::new(AtomicBool::new(false));
    let out = Arc::new(Mutex::new(None));
    let (s, o) = (stop.clone(), out.clone());
    let target = d.target.clone();
    let list = match d.list {
        Choice::Default => WordList::Default,
        Choice::BuiltIn(name) => WordList::BuiltIn(name.to_string()),
        Choice::File => WordList::File(d.file.trim().into()),
    };
    let (location, max_requests, record) = (d.location, d.max_requests, d.record);
    webprobe_core::util::spawn_contained("guess-params", move || {
        let done = guess(shared, &target, location, &list, max_requests, record, &s);
        *o.lock() = Some(done);
    });
    d.result = None;
    d.job = Some(Job { stop, out });
}

/// What the choices are made of; true when Start was clicked.
fn form(ui: &mut Ui, d: &mut Dialog) -> bool {
    let idle = d.job.is_none();
    ui.add_enabled_ui(idle, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label("Location");
            for loc in ParamLocation::ALL {
                ui.radio_value(&mut d.location, loc, loc.label());
            }
        });
        ui.horizontal(|ui| {
            ui.label("Word list");
            egui::ComboBox::from_id_salt("guess_params_list")
                .selected_text(d.list.label())
                .show_ui(ui, |ui| {
                    let built_in =
                        webprobe_core::payload_lists::built_in_names().map(Choice::BuiltIn);
                    for choice in [Choice::Default, Choice::File].into_iter().chain(built_in) {
                        ui.selectable_value(&mut d.list, choice, choice.label());
                    }
                });
        });
        if d.list == Choice::File {
            crate::file_chooser::path_field(
                ui,
                "guess_params_file",
                &mut d.file,
                "One name per line",
                420.0,
                crate::file_chooser::Mode::Open,
            );
        }
        ui.horizontal(|ui| {
            ui.label("Request limit");
            ui.add(egui::DragValue::new(&mut d.max_requests).range(1..=100_000));
        });
        ui.checkbox(&mut d.record, "Record what is found as issues");
    });
    if let Some(method) = &d.unsafe_method {
        ui.label(
            RichText::new(format!(
                "This is a {method} request. It is sent many times, which may change data."
            ))
            .color(theme::ink_dim()),
        );
    }
    let ready = idle && (d.list != Choice::File || !d.file.trim().is_empty());
    ui.add_enabled(ready, egui::Button::new("Start")).clicked()
}

/// The found names; returns the one to send to Repeater.
fn results(ui: &mut Ui, done: &Done) -> Option<usize> {
    ui.label(&done.summary);
    let mut send = None;
    let row = ui.spacing().interact_size.y;
    egui::ScrollArea::vertical()
        .id_salt("guess_params_results")
        .max_height(260.0)
        .show_rows(ui, row, done.hits.len(), |ui, range| {
            for i in range {
                let h = &done.hits[i];
                ui.horizontal(|ui| {
                    if ui.button("Send to Repeater").clicked() {
                        send = Some(i);
                    }
                    ui.label(RichText::new(&h.name).monospace());
                    ui.label(RichText::new(&h.reason).color(theme::ink_dim()));
                });
            }
        });
    send
}

/// A Repeater tab with the dialog's request and the one name added.
fn to_repeater(app: &mut crate::App, target: &Target, location: ParamLocation, name: &str) {
    let raw = pd::inject(&target.base, location, &[name], &["1".to_string()]);
    crate::util::remember_binary_body(&raw);
    let id = app.shared.rep.new_tab_id();
    webprobe_core::conversion_tags::traffic::came_with_traffic(&app.shared, id, &raw);
    let mut tabs = app.shared.repeaters.lock();
    tabs.push(crate::repeater_ops::new_tab(
        id,
        &target.host,
        target.port,
        target.https,
        String::from_utf8_lossy(&raw).into_owned(),
    ));
    app.repeater.sel = tabs.len() - 1;
    drop(tabs);
    toast(Level::Success, "Sent to Repeater");
}

/// Draw the dialog. Called every frame from `engagement::windows`.
pub(crate) fn window(app: &mut crate::App, ctx: &egui::Context) {
    let Some(d) = app.eng.guess.dialog.as_mut() else {
        return;
    };
    let finished = d.job.as_ref().and_then(|j| j.out.lock().take());
    if let Some(done) = finished {
        d.result = Some(done);
        d.job = None;
    }
    let mut open = true;
    let mut begin = false;
    let mut send = None;
    crate::dialog::window("Guess parameters")
        .id(egui::Id::unique("guess_params"))
        .default_pos(theme::window_pos(ctx))
        .default_width(480.0)
        .show_dialog(ctx, &mut open, |ui| {
            ui.label(RichText::new(&d.url).strong());
            begin = form(ui, d);
            if let Some(job) = &d.job {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Guessing");
                    if ui.button("Stop").clicked() {
                        job.stop.store(true, Ordering::SeqCst);
                    }
                });
            }
            match &d.result {
                Some(Ok(done)) => send = results(ui, done),
                Some(Err(e)) => {
                    ui.label(e.to_string());
                }
                None => {}
            }
        });
    if begin {
        start(app.shared.clone(), d);
    }
    if d.job.is_some() {
        ctx.request_repaint_after(std::time::Duration::from_millis(200));
    }
    let picked = match (&d.result, send) {
        (Some(Ok(done)), Some(i)) => done
            .hits
            .get(i)
            .map(|h| (d.target.clone(), done.location, h.name.clone())),
        _ => None,
    };
    if !open {
        app.eng.guess.dialog = None;
    }
    if let Some((target, location, name)) = picked {
        to_repeater(app, &target, location, &name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// A local page that shows more when a `debug` cookie is sent.
    fn server() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        webprobe_core::util::spawn_contained("guess-test-server", move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let mut buf = vec![0u8; 65536];
                let mut n = 0;
                while n < buf.len() && !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf[n..]) {
                        Ok(0) | Err(_) => break,
                        Ok(k) => n += k,
                    }
                }
                let body = if String::from_utf8_lossy(&buf[..n]).contains("debug=") {
                    "<p>shop</p><pre>debug on\nuser admin</pre>"
                } else {
                    "<p>shop</p>"
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        port
    }

    #[test]
    fn a_cookie_found_from_the_dialog_is_recorded_as_an_issue() {
        let port = server();
        let shared = Shared::in_memory();
        let mut state = State::default();
        state.open_for(
            false,
            "127.0.0.1",
            port,
            b"GET /shop HTTP/1.1\nHost: 127.0.0.1\nConnection: close\n\n",
        );
        let target = state.dialog.as_ref().unwrap().target.clone();
        let done = guess(
            shared.clone(),
            &target,
            ParamLocation::Cookie,
            &WordList::Default,
            200,
            true,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(
            done.hits.iter().any(|h| h.name == "debug"),
            "{}",
            done.summary
        );
        assert!(
            shared
                .issues
                .lock()
                .iter()
                .any(|i| i.name == "Hidden cookie")
        );
    }

    #[test]
    fn a_post_is_warned_about() {
        let mut state = State::default();
        state.open_for(
            true,
            "h.test",
            443,
            b"POST /a HTTP/1.1\r\nHost: h.test\r\n\r\n",
        );
        let d = state.dialog.as_ref().unwrap();
        assert_eq!(d.unsafe_method.as_deref(), Some("POST"));
        assert_eq!(d.url, "https://h.test:443/a");
    }
}
