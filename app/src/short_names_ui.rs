//! "List IIS short names" on one folder of a site: the window opened from
//! the site map's Engagement tools, with the limits of the run, Start,
//! Pause and Stop, and the names as they are found. The work is
//! `webprobe_core::iis_short_names`; the Target scope is asked before each
//! request.

use std::sync::Arc;
use std::time::Duration;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::iis_short_names::{
    self as isn, Control, ShortName, ShortNameConfig, ShortNameError, ShortNameRun,
};

use crate::dialog::WindowExt as _;
use crate::net::Shared;
use crate::sync::Mutex;
use crate::theme;

type Outcome = Result<ShortNameRun, ShortNameError>;

struct Job {
    control: Arc<Control>,
    out: Arc<Mutex<Option<Outcome>>>,
}

struct Dialog {
    /// The folder to list: `scheme://host[:port]/path/`.
    url: String,
    max_requests: usize,
    threads: usize,
    delay_ms: u64,
    rare_chars: bool,
    job: Option<Job>,
    result: Option<Outcome>,
}

impl Dialog {
    fn config(&self) -> ShortNameConfig {
        ShortNameConfig {
            threads: self.threads,
            max_requests: self.max_requests,
            delay: Duration::from_millis(self.delay_ms),
            rare_chars: self.rare_chars,
            ..Default::default()
        }
    }
}

impl Drop for Dialog {
    /// Closing or replacing the window ends its run.
    fn drop(&mut self) {
        if let Some(job) = &self.job {
            job.control.stop();
        }
    }
}

/// Kept in the engagement state.
#[derive(Default)]
pub struct State {
    dialog: Option<Dialog>,
}

impl State {
    /// Open the window on the folder `branch` of `origin`.
    pub fn open_for(&mut self, origin: &str, branch: &str) {
        let defaults = ShortNameConfig::default();
        self.dialog = Some(Dialog {
            url: format!("{origin}{}", isn::folder_of(branch)),
            max_requests: defaults.max_requests,
            threads: defaults.threads,
            delay_ms: 0,
            rare_chars: false,
            job: None,
            result: None,
        });
    }
}

/// One run, with the Target scope asked before each request.
fn list(shared: Arc<Shared>, url: &str, cfg: &ShortNameConfig, control: &Control) -> Outcome {
    let scope = shared.clone();
    let gate = move |url: &str| scope.scope.lock().admits_found(url);
    isn::run_on(shared, url, cfg, &gate, control)
}

fn start(shared: Arc<Shared>, d: &mut Dialog) {
    let control = Arc::new(Control::new());
    let out = Arc::new(Mutex::new(None));
    let (c, o) = (control.clone(), out.clone());
    let (url, cfg) = (d.url.trim().to_string(), d.config());
    let window = shared.clone();
    webprobe_core::util::spawn_contained("iis-short-names", move || {
        let done = list(shared, &url, &cfg, &c);
        *o.lock() = Some(done);
        window.wake();
    });
    d.result = None;
    d.job = Some(Job { control, out });
}

/// The limits of the run; true when Start was clicked.
fn form(ui: &mut Ui, d: &mut Dialog) -> bool {
    let idle = d.job.is_none();
    ui.add_enabled_ui(idle, |ui| {
        ui.horizontal(|ui| {
            ui.label("Folder");
            let out = ui.add(
                egui::TextEdit::singleline(&mut d.url)
                    .id_salt("short_names_url")
                    .desired_width(380.0),
            );
            out.widget_info(|| {
                egui::WidgetInfo::labeled(egui::accesskit::Role::TextInput, true, "Folder")
            });
        });
        ui.horizontal(|ui| {
            ui.label("Request limit");
            ui.add(egui::DragValue::new(&mut d.max_requests).range(1..=1_000_000));
            ui.label("Requests at once");
            ui.add(egui::DragValue::new(&mut d.threads).range(1..=isn::MAX_THREADS));
            ui.label("Delay (ms)");
            ui.add(egui::DragValue::new(&mut d.delay_ms).range(0..=60_000));
        });
        ui.checkbox(
            &mut d.rare_chars,
            "Also try the rare characters $ ( ) & ! # % ' @ ^ ` { }",
        );
    });
    ui.label(
        RichText::new(
            "Sends many requests for paths that do not exist. Each is checked against the Target scope before it goes.",
        )
        .color(theme::ink_dim()),
    );
    ui.add_enabled(idle && !d.url.trim().is_empty(), egui::Button::new("Start"))
        .clicked()
}

/// The names, one a row.
fn names(ui: &mut Ui, names: &[ShortName]) {
    if names.is_empty() {
        return;
    }
    let row = ui.spacing().interact_size.y;
    egui::ScrollArea::vertical()
        .id_salt("short_names_results")
        .max_height(280.0)
        .auto_shrink([false, true])
        .show_rows(ui, row, names.len(), |ui, range| {
            for name in &names[range] {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&name.path).monospace());
                    let kind = if name.has_extension {
                        "file"
                    } else {
                        "folder, or a file without an extension"
                    };
                    ui.label(RichText::new(kind).color(theme::ink_dim()));
                });
            }
        });
    if ui.button("Copy names").clicked() {
        let text: Vec<&str> = names.iter().map(|n| n.path.as_str()).collect();
        ui.ctx().copy_text(text.join("\n"));
    }
}

/// Draw the window. Called every frame from `engagement::windows`.
pub(crate) fn window(app: &mut crate::App, ctx: &egui::Context) {
    let Some(d) = app.eng.short_names.dialog.as_mut() else {
        return;
    };
    let finished = d.job.as_ref().and_then(|j| j.out.lock().take());
    if let Some(done) = finished {
        d.result = Some(done);
        d.job = None;
    }
    let mut open = true;
    let mut begin = false;
    crate::dialog::window("IIS short names")
        .id(egui::Id::unique("iis_short_names"))
        .default_pos(theme::window_pos(ctx))
        .default_width(560.0)
        .show_dialog(ctx, &mut open, |ui| {
            begin = form(ui, d);
            if let Some(job) = &d.job {
                let paused = job.control.is_paused();
                let found = job.control.found();
                ui.horizontal(|ui| {
                    if paused {
                        ui.label("Paused");
                    } else {
                        ui.spinner();
                        ui.label("Running");
                    }
                    ui.label(webprobe_core::util::plurals(format!(
                        "{} request(s), {} name(s)",
                        job.control.sent(),
                        found.len()
                    )));
                    if paused {
                        if ui.button("Resume").clicked() {
                            job.control.resume();
                        }
                    } else if ui.button("Pause").clicked() {
                        job.control.pause();
                    }
                    if ui.button("Stop").clicked() {
                        job.control.stop();
                    }
                });
                names(ui, &found);
            }
            match &d.result {
                Some(Ok(done)) => {
                    ui.add(egui::Label::new(isn::summary(done)).wrap());
                    names(ui, &done.names);
                }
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
        ctx.request_repaint_after(Duration::from_millis(200));
    }
    if !open {
        app.eng.short_names.dialog = None;
    }
}

#[cfg(test)]
#[path = "short_names_ui_tests.rs"]
mod tests;
