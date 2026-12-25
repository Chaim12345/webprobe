//! "WebProbe Clickbandit" (#2148): the window that hands out the click
//! recorder. The recorder is a script the tester runs in the target page, in
//! their own browser; it is made by `webprobe_core::clickbandit`. The window
//! also says whether the target can be framed at all, from the newest
//! response in the history. Nothing is sent from here, and nothing runs while
//! the window is closed.

use std::ops::ControlFlow;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::clickbandit::{self, Framing, Options};
use webprobe_core::history::{Row, Which};

use crate::dialog::WindowExt as _;
use crate::net::{Listed as _, Shared};
use crate::theme;

/// The clickjacking issues that offer this tool, by name.
const ISSUES: [&str; 2] = [
    "Frameable response (potential Clickjacking)",
    "Content security policy: allows clickjacking",
];

struct Dialog {
    options: Options,
    /// The page to make the proof of concept for, as typed.
    url: String,
    /// What the history says about framing `url`: the text, and whether it
    /// is a refusal.
    checked: Option<(String, bool)>,
    /// Where "Save script" writes.
    path: String,
    /// How the last save ended.
    saved: String,
}

/// Kept in the engagement state.
#[derive(Default)]
pub struct State {
    dialog: Option<Dialog>,
}

impl State {
    /// Open the window; an open one stays as it is.
    pub fn open(&mut self) {
        self.dialog.get_or_insert_with(|| Dialog {
            options: Options::default(),
            url: String::new(),
            checked: None,
            path: String::new(),
            saved: String::new(),
        });
    }

    /// Open the window for the page of an issue, and say at once whether
    /// the history shows that it can be framed. An issue keeps the host and
    /// the path; the scheme and the port come from the history.
    pub fn open_for_issue(&mut self, shared: &Shared, host: &str, path: &str) {
        self.open();
        let Some(d) = self.dialog.as_mut() else {
            return;
        };
        let same = |e: &Row| e.host() == host && e.path().split('?').next() == Some(path);
        match newest(shared, same) {
            Some((url, framing)) => {
                d.url = url;
                d.checked = Some(said(&framing));
            }
            None => {
                d.url = format!("https://{host}{path}");
                d.checked = Some(check(shared, &d.url));
            }
        }
    }

    pub fn is_open(&self) -> bool {
        self.dialog.is_some()
    }
}

/// Whether an issue of this name is about clickjacking, so that its page
/// offers the tool.
pub fn offered_for(issue_name: &str) -> bool {
    ISSUES.contains(&issue_name)
}

/// `scheme://host[:port]` and the path of a typed address, in the form the
/// history lists them: no default port, no fragment, and "/" for no path.
fn origin_and_path(url: &str) -> Option<(String, String)> {
    let url = url.trim().split('#').next().unwrap_or_default();
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default = match scheme.as_str() {
        "http" => ":80",
        "https" => ":443",
        _ => return None,
    };
    let at = rest.find(['/', '?']).unwrap_or(rest.len());
    let (host, path) = rest.split_at(at);
    if host.is_empty() {
        return None;
    }
    let host = host.strip_suffix(default).unwrap_or(host);
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    Some((format!("{scheme}://{host}"), path))
}

/// What the newest stored response that `wanted` accepts says about
/// framing its page, with the page's address. Reads the history only.
fn newest(shared: &Shared, mut wanted: impl FnMut(&Row) -> bool) -> Option<(String, Framing)> {
    let mut found = None;
    shared.history.walk_newest(Which::All, |e| {
        if e.has_response() && wanted(e) {
            found = Some(e.entry());
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    let entry = found?;
    let framing = clickbandit::framing_of_response(entry.resp_raw.as_deref()?)?;
    Some((crate::site_index::url_of(&*entry), framing))
}

fn said(framing: &Framing) -> (String, bool) {
    (framing.text(), matches!(framing, Framing::Refused(_)))
}

/// What the history says about framing `url`: the text for the user, and
/// whether it is a refusal.
fn check(shared: &Shared, url: &str) -> (String, bool) {
    let Some((origin, path)) = origin_and_path(url) else {
        return (
            "Give the page's whole address, starting with http:// or https://.".to_string(),
            false,
        );
    };
    let same = |e: &Row| e.path() == path && crate::net::history_host_is(e, &origin);
    match newest(shared, same) {
        Some((_, framing)) => said(&framing),
        None => (
            "The history has no response for this address yet. Load the page through the proxy, then check again.".to_string(),
            false,
        ),
    }
}

fn small(text: &str) -> RichText {
    RichText::new(text).size(12.0).color(theme::ink_dim())
}

fn contents(ui: &mut Ui, d: &mut Dialog, shared: &Shared) {
    ui.add(
        egui::Label::new(
            "Makes a clickjacking proof of concept. You record clicks on the target page in your browser, and get one HTML page that lays the target in a frame under a decoy button. Use it only on targets you are allowed to test.",
        )
        .wrap(),
    );
    ui.add_space(4.0);
    for step in [
        "1. Open the target page in the browser, signed in as the victim would be.",
        "2. Open the browser's console (F12), paste the script and press Enter.",
        "3. Click what the victim is to click, in order, then choose Finish.",
        "4. In the review, set transparency, zoom and position, then Save as HTML.",
    ] {
        ui.add(egui::Label::new(step).wrap());
    }
    ui.add_space(6.0);
    ui.checkbox(
        &mut d.options.block_clicks,
        "Stop clicks from acting on the page while recording",
    );
    ui.checkbox(
        &mut d.options.sandbox,
        "Sandbox the frame (stops frame-busting scripts)",
    );
    if d.options.sandbox {
        ui.horizontal_wrapped(|ui| {
            ui.add_space(18.0);
            for flag in clickbandit::ALLOW_FLAGS {
                let mut on = d.options.allow.iter().any(|a| a == flag);
                if ui.checkbox(&mut on, flag).changed() {
                    d.options.allow.retain(|a| a != flag);
                    if on {
                        d.options.allow.push(flag.to_string());
                    }
                }
            }
        });
    }
    ui.add(
        egui::Label::new(small(
            "Both can be changed again in the browser. The script asks for the page's own address once more, to read its headers; it loads nothing else.",
        ))
        .wrap(),
    );
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if ui.button("Copy script").clicked() {
            ui.ctx().copy_text(clickbandit::script(&d.options));
            crate::feedback::toast(
                crate::feedback::Level::Success,
                "The Clickbandit script is on the clipboard",
            );
        }
        crate::file_chooser::path_field(
            ui,
            "clickbandit_script",
            &mut d.path,
            "File to save the script to",
            260.0,
            crate::file_chooser::Mode::Save,
        );
        let path = d.path.trim().to_string();
        if ui
            .add_enabled(!path.is_empty(), egui::Button::new("Save script"))
            .clicked()
            && crate::export_guard::may_write(ui.ctx(), "clickbandit", &path)
        {
            d.saved = match std::fs::write(&path, clickbandit::script(&d.options)) {
                Ok(()) => format!("Saved to {path}"),
                Err(e) => format!("Not saved: {e}"),
            };
        }
    });
    if !d.saved.is_empty() {
        ui.label(small(&d.saved));
    }
    ui.separator();
    ui.label(RichText::new("Can the target be framed?").strong());
    ui.horizontal(|ui| {
        let field = ui.add(
            egui::TextEdit::singleline(&mut d.url)
                .id_salt("clickbandit_url")
                .hint_text("https://target.example/page")
                .desired_width(380.0),
        );
        field.widget_info(|| {
            egui::WidgetInfo::labeled(egui::accesskit::Role::TextInput, true, "Target page")
        });
        if field.changed() {
            d.checked = None;
        }
        let entered = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if ui
            .add_enabled(!d.url.trim().is_empty(), egui::Button::new("Check"))
            .clicked()
            || (entered && !d.url.trim().is_empty())
        {
            d.checked = Some(check(shared, &d.url));
        }
    });
    if let Some((text, refused)) = &d.checked {
        let colour = if *refused {
            theme::warn()
        } else {
            theme::ink()
        };
        ui.add(egui::Label::new(RichText::new(text).color(colour)).wrap());
    }
    ui.add(
        egui::Label::new(small(
            "Read from the newest response for this address in the history. Nothing is sent.",
        ))
        .wrap(),
    );
}

/// Draw the window. Called every frame from `engagement::windows`.
pub(crate) fn window(app: &mut crate::App, ctx: &egui::Context) {
    let Some(d) = app.eng.clickbandit.dialog.as_mut() else {
        return;
    };
    let mut open = true;
    crate::dialog::window("WebProbe Clickbandit")
        .id(egui::Id::unique("clickbandit"))
        .default_pos(theme::window_pos(ctx))
        .default_width(600.0)
        .show_dialog(ctx, &mut open, |ui| contents(ui, d, &app.shared));
    if !open {
        app.eng.clickbandit.dialog = None;
    }
}

/// The button a clickjacking issue shows under its text.
pub(crate) fn issue_button(app: &mut crate::App, ui: &mut Ui, issue: &crate::scan::ScanIssue) {
    if !offered_for(&issue.name) {
        return;
    }
    if ui
        .button("Make a proof of concept (Clickbandit)")
        .on_hover_text("Opens WebProbe Clickbandit for this page. Nothing is sent.")
        .clicked()
    {
        app.eng
            .clickbandit
            .open_for_issue(&app.shared, &issue.host, &issue.path);
    }
}

#[cfg(test)]
#[path = "clickbandit_ui_tests.rs"]
mod tests;
