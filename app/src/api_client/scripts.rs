//! The builder's Scripts section, the same two editors for a collection or
//! folder, and what the response view says about the scripts of a send.

use eframe::egui::{self, RichText, Ui};
use webprobe_core::api_client::{self as engine, HandReport, Item, Kept, ProjectApiClient};
use webprobe_core::api_workbench::TestOutcome;
use webprobe_core::net;

use crate::{feedback, theme};

use super::ApiView;
use super::tabs::RequestTab;
use super::tree::NodeKey;

const PRE_HINT: &str = "pm.environment.set(\"ts\", Date.now());";
const POST_HINT: &str = "pm.test(\"ok\", () => pm.response.to.have.status(200));";

/// Script hosts as typed, one by one.
pub fn host_list(typed: &str) -> Vec<String> {
    typed
        .split([',', ' '])
        .filter(|h| !h.is_empty())
        .map(str::to_string)
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tone {
    Good,
    Bad,
    Warn,
    Plain,
    Dim,
}

/// A report as the rows of the Tests section, made once.
pub struct Report {
    rows: Vec<(Tone, String)>,
    /// The section's tab: "Tests (1/2)".
    pub label: String,
    /// Shown beside the status: why a script ended early.
    pub banner: Option<String>,
    /// Why nothing went out.
    pub not_sent: Option<String>,
    /// What the rows hold, for the history's bound.
    pub bytes: usize,
}

/// One row each, however a script broke its text.
fn push(rows: &mut Vec<(Tone, String)>, tone: Tone, text: &str) {
    rows.push((tone, text.replace(['\r', '\n'], " ")));
}

impl Report {
    pub fn new(report: HandReport) -> Report {
        let mut rows = Vec::new();
        if let Some(why) = &report.not_sent {
            push(&mut rows, Tone::Bad, why);
        }
        for why in &report.stopped {
            push(&mut rows, Tone::Bad, &format!("Ended early: {why}"));
        }
        let banner = report
            .stopped
            .first()
            .map(|why| format!("Ended early: {why}").replace(['\r', '\n'], " "));
        let mut passed = 0;
        for test in &report.tests {
            let (tone, line) = match &test.outcome {
                TestOutcome::Passed => {
                    passed += 1;
                    (Tone::Good, format!("PASS  {}", test.name))
                }
                TestOutcome::Failed(why) => (Tone::Bad, format!("FAIL  {}: {why}", test.name)),
                TestOutcome::NotRun(why) => (Tone::Warn, format!("NOT RUN  {}: {why}", test.name)),
            };
            push(&mut rows, tone, &line);
        }
        for note in &report.notes {
            push(&mut rows, Tone::Warn, note);
        }
        for line in &report.console {
            push(&mut rows, Tone::Plain, &format!("console: {line}"));
        }
        if !report.variables.is_empty() {
            let kept = match &report.kept {
                Kept::Environment(name) => format!("applied to the environment {name}"),
                Kept::Session => {
                    "kept for this session only: choose an environment to keep it".to_string()
                }
                Kept::NotApplied => "not applied: the send was stopped".to_string(),
            };
            push(
                &mut rows,
                Tone::Dim,
                &format!("Variables set by the scripts, {kept}"),
            );
            for var in &report.variables {
                let line = match &var.value {
                    Some(value) => format!("{} = {value}", var.name),
                    None => format!("{} removed", var.name),
                };
                push(&mut rows, Tone::Plain, &line);
            }
        }
        if rows.is_empty() {
            push(
                &mut rows,
                Tone::Dim,
                "The scripts ran and reported nothing.",
            );
        }
        let label = match report.tests.len() {
            0 => "Tests".to_string(),
            n => format!("Tests ({passed}/{n})"),
        };
        let bytes = rows.iter().map(|(_, text)| text.len()).sum();
        Report {
            rows,
            label,
            banner,
            not_sent: report.not_sent,
            bytes,
        }
    }

    /// For a send cancelled before its response.
    pub fn cancelled() -> Report {
        let why = "The scripts were stopped by Stop. What they set was not applied.";
        Report {
            rows: vec![(Tone::Bad, why.to_string())],
            label: "Tests".to_string(),
            banner: Some(why.to_string()),
            not_sent: None,
            bytes: why.len(),
        }
    }
}

/// The Tests section: only the rows in view are laid out.
pub fn show_report(report: &Report, id: &str, ui: &mut Ui) {
    let height = ui.text_style_height(&egui::TextStyle::Body);
    egui::ScrollArea::both()
        .id_salt(("api_tests", id))
        .auto_shrink([false, false])
        .show_rows(ui, height, report.rows.len(), |ui, range| {
            for (tone, text) in &report.rows[range] {
                let ink = match tone {
                    Tone::Good => theme::good(),
                    Tone::Bad => theme::bad(),
                    Tone::Warn => theme::warn(),
                    Tone::Plain => theme::ink(),
                    Tone::Dim => theme::ink_dim(),
                };
                ui.add(egui::Label::new(RichText::new(text.as_str()).color(ink)).extend());
            }
        });
}

/// A titled script editor.
fn editor(ui: &mut Ui, id: egui::Id, label: &str, hint: &str, text: &mut String) -> egui::Response {
    ui.label(RichText::new(label).size(12.5).color(theme::ink_dim()));
    ui.add(
        egui::TextEdit::multiline(text)
            .id(id)
            .code_editor()
            .hint_text(hint)
            .desired_rows(5)
            .desired_width(f32::INFINITY),
    )
}

/// The two editors of one level, their ids told apart by `of`.
pub fn editors(
    ui: &mut Ui,
    of: &str,
    pre: &mut String,
    post: &mut String,
) -> (egui::Response, egui::Response) {
    let pre = editor(
        ui,
        egui::Id::unique(("api_pre_script", of)),
        "Pre-request",
        PRE_HINT,
        pre,
    );
    let post = editor(
        ui,
        egui::Id::unique(("api_post_script", of)),
        "Post-response",
        POST_HINT,
        post,
    );
    (pre, post)
}

/// The builder's Scripts section for the request of `tab`.
pub fn request_section(tab: &mut RequestTab, hosts: &mut String, ui: &mut Ui) {
    let has = tab.has_scripts();
    let mut run = !tab.skip_scripts;
    if ui
        .add_enabled(has, egui::Checkbox::new(&mut run, "Run scripts on Send"))
        .changed()
    {
        tab.skip_scripts = !run;
    }
    let (pre, post) = editors(
        ui,
        &tab.id,
        &mut tab.draft.pre_request_script,
        &mut tab.draft.post_response_script,
    );
    if pre.changed() || post.changed() {
        tab.edited();
    }
    ui.horizontal(|ui| {
        ui.label("Script hosts");
        ui.add(
            egui::TextEdit::singleline(hosts)
                .hint_text("hosts pm.sendRequest may also reach")
                .desired_width(320.0),
        );
    });
    ui.label(
        RichText::new(
            "The collection's and folders' scripts run before these, in that order, \
             on Send and in the Runner.",
        )
        .size(12.0)
        .color(theme::ink_dim()),
    );
}

/// A pause in typing this long writes a level's scripts.
const PAUSE: f64 = 0.5;

/// The scripts of the collection or folder the tree has selected.
#[derive(Default)]
pub struct Levels {
    /// Shown instead of the builder and the Runner.
    pub open: bool,
    level: Option<Level>,
    /// The revision and selection the level was read at.
    seen: Option<(Option<u64>, Option<NodeKey>)>,
}

struct Level {
    key: NodeKey,
    name: String,
    /// The selector's text.
    label: String,
    /// Tells its editors from another level's.
    of: String,
    pre: String,
    post: String,
    /// When it was last typed in, while that is not written.
    typed: Option<f64>,
}

impl Levels {
    /// The selector's text, while the tree selects a collection or folder.
    pub fn label(&self) -> Option<&str> {
        self.level.as_ref().map(|l| l.label.as_str())
    }
}

/// The name and scripts of the collection or folder at `key`.
fn scripts_at<'a>(
    section: &'a mut ProjectApiClient,
    key: &NodeKey,
) -> Option<(&'a str, &'a mut String, &'a mut String)> {
    let c = section
        .collections
        .iter_mut()
        .find(|c| c.id == key.collection)?;
    let Some((&last, above)) = key.path.split_last() else {
        return Some((
            &c.name,
            &mut c.pre_request_script,
            &mut c.post_response_script,
        ));
    };
    let mut items = &mut c.items;
    for &i in above {
        match items.get_mut(i) {
            Some(Item::Folder(f)) => items = &mut f.items,
            _ => return None,
        }
    }
    match items.get_mut(last) {
        Some(Item::Folder(f)) => Some((
            &f.name,
            &mut f.pre_request_script,
            &mut f.post_response_script,
        )),
        _ => None,
    }
}

/// The same, to read: the section is not copied for it.
fn read(shared: &net::Shared, key: &NodeKey) -> Option<Level> {
    let section = engine::current(shared);
    let c = section
        .collections
        .iter()
        .find(|c| c.id == key.collection)?;
    let mut at = (&c.name, &c.pre_request_script, &c.post_response_script);
    let mut items = &c.items;
    for &i in &key.path {
        let Some(Item::Folder(f)) = items.get(i) else {
            return None;
        };
        at = (&f.name, &f.pre_request_script, &f.post_response_script);
        items = &f.items;
    }
    let (name, pre, post) = at;
    Some(Level {
        key: key.clone(),
        name: name.clone(),
        label: format!("Scripts: {name}"),
        of: format!("level {} {:?}", key.collection, key.path),
        pre: pre.clone(),
        post: post.clone(),
        typed: None,
    })
}

/// Write what was typed into its collection or folder.
fn write(shared: &net::Shared, level: &mut Level) {
    level.typed = None;
    let done = engine::update(shared, |section| {
        let (name, pre, post) = scripts_at(section, &level.key).ok_or(())?;
        // Positions move: another node may stand there now.
        if name != level.name {
            return Err(());
        }
        pre.clone_from(&level.pre);
        post.clone_from(&level.post);
        Ok(())
    });
    if done.is_err() {
        feedback::toast(
            feedback::Level::Error,
            format!("{} has moved: its scripts were not saved", level.name),
        );
    }
}

/// Write typed scripts once the typing pauses or their editor is left, so a
/// large collection is not rebuilt at every key. Called every frame,
/// whichever tab is shown.
pub fn save_level_scripts(view: &mut ApiView, shared: &net::Shared, ctx: &egui::Context) {
    let shown = view.levels.open;
    let Some(level) = &mut view.levels.level else {
        return;
    };
    let Some(typed) = level.typed else { return };
    let focused = ctx.memory(|m| {
        ["api_pre_script", "api_post_script"]
            .iter()
            .any(|id| m.has_focus(egui::Id::unique((*id, level.of.as_str()))))
    });
    let idle = ctx.input(|i| i.time) - typed;
    if !shown || !focused || idle >= PAUSE {
        write(shared, level);
    } else {
        ctx.request_repaint_after(std::time::Duration::from_secs_f64(PAUSE - idle));
    }
}

/// Follow the tree's selection and the engine's copy.
pub fn sync_levels(view: &mut ApiView, shared: &net::Shared) {
    let revision = view.seen;
    let selected = &view.tree.selected;
    let levels = &mut view.levels;
    if levels
        .seen
        .as_ref()
        .is_some_and(|(r, s)| *r == revision && s == selected)
    {
        return;
    }
    levels.seen = Some((revision, selected.clone()));
    // What is being typed wins over a change from elsewhere.
    if let Some(level) = &mut levels.level
        && level.typed.is_some()
    {
        if selected.as_ref() == Some(&level.key) {
            return;
        }
        write(shared, level);
    }
    levels.level = selected.as_ref().and_then(|key| read(shared, key));
    levels.open &= levels.level.is_some();
}

/// The editors of the selected collection or folder.
pub fn show_level(view: &mut ApiView, ui: &mut Ui) {
    let Some(level) = &mut view.levels.level else {
        return;
    };
    ui.label(
        RichText::new("These run for every request below, before its own.")
            .size(12.0)
            .color(theme::ink_dim()),
    );
    egui::ScrollArea::vertical()
        .id_salt(("api_level_scripts", level.of.as_str()))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let (pre, post) = editors(ui, &level.of, &mut level.pre, &mut level.post);
            if pre.changed() || post.changed() {
                level.typed = Some(ui.input(|i| i.time));
            }
        });
}
