//! #1253: Burp's Intruder attack history. Every attack is kept until it is
//! deleted: starting a new attack in a tab moves the tab's previous one
//! here, closing a results window asks (or follows Settings > Tools >
//! Intruder > "Behavior when closing result windows") whether the attack
//! goes on in the background, stays in memory, is saved to the project file
//! or is discarded, and the Dashboard lists the kept attacks, reopens their
//! windows and deletes them. The history lives in `App::dash`.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use eframe::egui::{self, RichText, Ui};

use crate::App;
use crate::intruder_run::RunState;
use crate::intruder_ui::AttackWindow;
use crate::theme;

/// "When closing attacks that are in progress:" (Burp codes 1 to 3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RunningClose {
    Continue,
    Delete,
    #[default]
    Ask,
}

impl RunningClose {
    pub const ALL: [Self; 3] = [Self::Continue, Self::Delete, Self::Ask];

    pub fn code(self) -> u8 {
        match self {
            Self::Continue => 1,
            Self::Delete => 2,
            Self::Ask => 3,
        }
    }

    pub fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Continue,
            2 => Self::Delete,
            _ => Self::Ask,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Continue => "Continue my attack in the background",
            Self::Delete => "Delete my attack",
            Self::Ask => "Ask me what to do each time",
        }
    }
}

/// "When closing finished attacks:" (Burp codes 1 to 4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FinishedClose {
    Save,
    Keep,
    Delete,
    #[default]
    Ask,
}

impl FinishedClose {
    pub const ALL: [Self; 4] = [Self::Save, Self::Keep, Self::Delete, Self::Ask];

    pub fn code(self) -> u8 {
        match self {
            Self::Save => 1,
            Self::Keep => 2,
            Self::Delete => 3,
            Self::Ask => 4,
        }
    }

    pub fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Save,
            2 => Self::Keep,
            3 => Self::Delete,
            _ => Self::Ask,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Save => "Save my attack to the project file",
            Self::Keep => "Keep in memory",
            Self::Delete => "Delete my attack",
            Self::Ask => "Ask me what to do each time",
        }
    }
}

/// Settings > Tools > Intruder > "Behavior when closing result windows".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CloseSettings {
    pub running: RunningClose,
    pub finished: FinishedClose,
}

impl CloseSettings {
    pub fn to_project(self) -> crate::project::ProjectIntruderClose {
        crate::project::ProjectIntruderClose {
            running: self.running.code(),
            finished: self.finished.code(),
        }
    }

    pub fn from_project(p: crate::project::ProjectIntruderClose) -> Self {
        Self {
            running: RunningClose::from_code(p.running),
            finished: FinishedClose::from_code(p.finished),
        }
    }
}

/// What becomes of an attack whose results window closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// A running attack goes on; the Dashboard shows it.
    Continue,
    KeepInMemory,
    SaveToProject,
    /// Stopped (when running) and dropped.
    Discard,
}

/// The dialog a close asks with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prompt {
    /// "Continue attack?" (a running attack).
    ContinueAttack,
    /// "Save attack?" (a finished one); "Save to project file" only when
    /// the project is a file on disk.
    SaveAttack { can_save: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseStep {
    Apply(Disposition),
    Ask(Prompt),
}

/// What closing a results window does, from the settings: Burp's
/// burp.Zpnh.ZO (running) and Zh (finished). "Save my attack to the project
/// file" in a temporary project, which has no file, keeps it in memory.
pub fn close_step(running: bool, settings: CloseSettings, project_on_disk: bool) -> CloseStep {
    use CloseStep::{Apply, Ask};
    use Disposition as D;
    if running {
        return match settings.running {
            RunningClose::Continue => Apply(D::Continue),
            RunningClose::Delete => Apply(D::Discard),
            RunningClose::Ask => Ask(Prompt::ContinueAttack),
        };
    }
    match settings.finished {
        FinishedClose::Save if project_on_disk => Apply(D::SaveToProject),
        FinishedClose::Save | FinishedClose::Keep => Apply(D::KeepInMemory),
        FinishedClose::Delete => Apply(D::Discard),
        FinishedClose::Ask => Ask(Prompt::SaveAttack {
            can_save: project_on_disk,
        }),
    }
}

/// "Don't ask again": the answer becomes the setting.
pub fn remember(settings: &mut CloseSettings, prompt: Prompt, answer: Disposition) {
    match prompt {
        Prompt::ContinueAttack => {
            settings.running = match answer {
                Disposition::Discard => RunningClose::Delete,
                _ => RunningClose::Continue,
            }
        }
        Prompt::SaveAttack { .. } => {
            settings.finished = match answer {
                Disposition::SaveToProject => FinishedClose::Save,
                Disposition::Discard => FinishedClose::Delete,
                Disposition::KeepInMemory | Disposition::Continue => FinishedClose::Keep,
            }
        }
    }
}

/// A temporary project's file (`webprobe-temporary-*`) is not the
/// project file Burp's "Save to project file" means.
pub fn project_on_disk(path: &str) -> bool {
    let name = std::path::Path::new(path.trim())
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    !name.is_empty() && !name.starts_with("webprobe-temporary-")
}

/// A results window's title, as Burp words it.
pub fn title(number: usize, target: &str) -> String {
    format!("{number}. Intruder attack of {target}")
}

/// An attack's target as the Target field writes it (the port only when
/// it is not the scheme's).
pub fn target_text(host: &str, port: u16, https: bool) -> String {
    let scheme = if https { "https" } else { "http" };
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == if https { 443 } else { 80 } {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

/// One attack of the history.
pub struct AttackEntry {
    pub number: usize,
    pub title: String,
    pub run: Arc<RunState>,
    /// Saved to the project file (else kept in memory only).
    pub saved: bool,
    pub win: AttackWindow,
}

impl AttackEntry {
    /// An attack with its window closed.
    pub fn new(number: usize, title: String, run: Arc<RunState>, saved: bool) -> Self {
        Self {
            number,
            title,
            run,
            saved,
            win: AttackWindow::default(),
        }
    }

    fn stop(&self) {
        self.run.stop.store(true, Ordering::SeqCst);
        self.run.paused.store(false, Ordering::SeqCst);
    }
}

/// Which window a close came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseTarget {
    /// The attack of the Intruder tab at this index (the shown one).
    Tab(usize),
    /// The history's attack with this number.
    History(usize),
}

/// A close waiting for the dialog's answer.
#[derive(Clone, Copy, Debug)]
pub struct PendingClose {
    pub target: CloseTarget,
    pub prompt: Prompt,
    pub dont_ask: bool,
}

/// The attack history, its close settings and an open close dialog.
#[derive(Default)]
pub struct AttackHistory {
    pub entries: Vec<AttackEntry>,
    /// The next attack's number (0 before the first: 1).
    next_no: usize,
    pub close: CloseSettings,
    pub pending: Option<PendingClose>,
}

impl AttackHistory {
    /// A number for a new attack: attacks are numbered across tabs.
    pub fn next_number(&mut self) -> usize {
        let n = self.next_no.max(1);
        self.next_no = n + 1;
        n
    }

    pub fn push(&mut self, entry: AttackEntry) {
        self.next_no = self.next_no.max(entry.number + 1);
        self.entries.push(entry);
    }

    pub fn get_mut(&mut self, number: usize) -> Option<&mut AttackEntry> {
        self.entries.iter_mut().find(|e| e.number == number)
    }

    /// Drop an attack, stopping it when it runs.
    pub fn delete(&mut self, number: usize) {
        if let Some(at) = self.entries.iter().position(|e| e.number == number) {
            self.entries.remove(at).stop();
        }
        if self
            .pending
            .is_some_and(|p| p.target == CloseTarget::History(number))
        {
            self.pending = None;
        }
    }

    /// Take an attack into the history, its window as it is: a tab's
    /// attack with its number (0: none yet, one from the counter) and the
    /// target its window title names. Returns the number.
    pub fn keep(
        &mut self,
        number: usize,
        target: &str,
        run: Arc<RunState>,
        win: AttackWindow,
        saved: bool,
    ) -> usize {
        let number = match number {
            0 => self.next_number(),
            n => n,
        };
        if self
            .pending
            .is_some_and(|p| matches!(p.target, CloseTarget::Tab(_)))
        {
            self.pending = None;
        }
        self.push(AttackEntry {
            number,
            title: title(number, target),
            run,
            saved,
            win,
        });
        number
    }

    pub fn any_running(&self) -> bool {
        self.entries.iter().any(|e| e.run.is_running())
    }

    /// Stop every attack and forget them (a project switch). The numbering
    /// and the settings stay.
    pub fn clear(&mut self) {
        for e in self.entries.drain(..) {
            e.stop();
        }
        self.pending = None;
    }
}

/// A results window asked to close: follow the setting, or ask.
pub fn request_close(app: &mut App, target: CloseTarget, running: bool) {
    if app.dash.attacks.pending.is_some() {
        return;
    }
    let on_disk = project_on_disk(&app.proj.path);
    match close_step(running, app.dash.attacks.close, on_disk) {
        CloseStep::Apply(d) => apply(app, target, d),
        CloseStep::Ask(prompt) => {
            app.dash.attacks.pending = Some(PendingClose {
                target,
                prompt,
                dont_ask: false,
            })
        }
    }
}

/// Close `target`'s window with `d`. The tab's attack leaves the tab: it
/// is dropped or kept in the history, its window closed.
pub fn apply(app: &mut App, target: CloseTarget, d: Disposition) {
    match target {
        CloseTarget::Tab(_) => {
            let next = app.intr.win.same_layout();
            let win = std::mem::replace(&mut app.intr.win, next);
            let Some(run) = app.intr.x.run.take() else {
                return;
            };
            if d == Disposition::Discard {
                run.stop.store(true, Ordering::SeqCst);
                run.paused.store(false, Ordering::SeqCst);
            } else {
                let target = app.intr.target.clone();
                let saved = d == Disposition::SaveToProject;
                let number = app
                    .dash
                    .attacks
                    .keep(app.intr.attack_no, &target, run, win, saved);
                if let Some(e) = app.dash.attacks.get_mut(number) {
                    e.win.open = false;
                }
            }
        }
        CloseTarget::History(n) => {
            if d == Disposition::Discard {
                app.dash.attacks.delete(n);
            } else if let Some(e) = app.dash.attacks.get_mut(n) {
                e.win.open = false;
                match d {
                    Disposition::SaveToProject => e.saved = true,
                    Disposition::KeepInMemory => e.saved = false,
                    _ => {}
                }
            }
        }
    }
}

/// The shown Intruder tab's attack results window. Closing it applies
/// "Behavior when closing result windows": the attack moves to the
/// history, or is dropped.
pub fn results_window(app: &mut App, ctx: &egui::Context) {
    if !app.intr.win.open {
        return;
    }
    let Some(state) = app.intr.x.run.clone() else {
        // An attack whose payloads are still being made opens once it starts.
        if app.intr.x.preparing.is_none() {
            app.intr.win.open = false;
        }
        return;
    };
    let title = title(app.intr.attack_no.max(1), &app.intr.target);
    let mut w = std::mem::take(&mut app.intr.win);
    let close = crate::intruder_ui::attack_window(
        app,
        ctx,
        egui::Id::unique("intr_results_window"),
        "",
        &title,
        &state,
        &mut w,
    );
    app.intr.win = w;
    if close {
        request_close(
            app,
            CloseTarget::Tab(app.intr.active_tab()),
            state.is_running(),
        );
    }
}

/// Every frame: the history's open results windows and the close dialog.
pub fn show(app: &mut App, ctx: &egui::Context) {
    let mut entries = std::mem::take(&mut app.dash.attacks.entries);
    let mut closing = Vec::new();
    for e in entries.iter_mut().filter(|e| e.win.open) {
        let run = Arc::clone(&e.run);
        let id = egui::Id::unique(("intr_results_window", e.number));
        let salt = format!("_attack{}", e.number);
        if crate::intruder_ui::attack_window(app, ctx, id, &salt, &e.title, &run, &mut e.win) {
            closing.push((e.number, run.is_running()));
        }
    }
    let added = std::mem::replace(&mut app.dash.attacks.entries, entries);
    app.dash.attacks.entries.extend(added);
    for (n, running) in closing {
        request_close(app, CloseTarget::History(n), running);
    }
    dialog(app, ctx);
}

/// Burp's "Continue attack?" / "Save attack?" dialog. Closing it cancels
/// the window's close.
fn dialog(app: &mut App, ctx: &egui::Context) {
    let Some(mut p) = app.dash.attacks.pending else {
        return;
    };
    // The attack went away meanwhile (deleted, or the tab's replaced).
    let gone = match p.target {
        CloseTarget::Tab(t) => app.intr.x.run.is_none() || app.intr.active_tab() != t,
        CloseTarget::History(n) => app.dash.attacks.get_mut(n).is_none(),
    };
    if gone {
        app.dash.attacks.pending = None;
        return;
    }
    let (title, lines): (&str, &[&str]) = match p.prompt {
        Prompt::ContinueAttack => (
            "Continue attack?",
            &[
                "Do you want Intruder to continue running this attack in the background?",
                "You can monitor its progress and access the results from the dashboard.",
            ],
        ),
        Prompt::SaveAttack { .. } => (
            "Save attack?",
            &[
                "If you keep the attack in memory, you can access it from the Dashboard until you close WebProbe.",
            ],
        ),
    };
    let mut open = true;
    let mut answer = None;
    egui::Window::new(title)
        .id(egui::Id::unique("intr_close_prompt"))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            for line in lines {
                ui.label(RichText::new(*line).size(13.0).color(theme::ink()));
            }
            ui.add_space(8.0);
            ui.checkbox(&mut p.dont_ask, "Don't ask again");
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let buttons: &[(&str, Disposition)] = match p.prompt {
                    Prompt::ContinueAttack => &[
                        ("Discard", Disposition::Discard),
                        ("Continue attack in background", Disposition::Continue),
                    ],
                    Prompt::SaveAttack { can_save: true } => &[
                        ("Save to project file", Disposition::SaveToProject),
                        ("Keep in memory", Disposition::KeepInMemory),
                        ("Discard", Disposition::Discard),
                    ],
                    Prompt::SaveAttack { can_save: false } => &[
                        ("Keep in memory", Disposition::KeepInMemory),
                        ("Discard", Disposition::Discard),
                    ],
                };
                for (label, d) in buttons {
                    if ui.button(*label).clicked() {
                        answer = Some(*d);
                    }
                }
            });
        });
    if let Some(d) = answer {
        app.dash.attacks.pending = None;
        if p.dont_ask {
            remember(&mut app.dash.attacks.close, p.prompt, d);
        }
        apply(app, p.target, d);
    } else if !open || crate::intruder_ui::escape_closes_window(ctx) {
        // Closing the dialog cancels the close: the window stays open.
        app.dash.attacks.pending = None;
    } else {
        app.dash.attacks.pending = Some(p);
    }
}

/// The history's cards in the Dashboard's Tasks rail, newest first: a
/// click reopens the results window, the bin deletes the attack.
pub fn cards(app: &mut App, ui: &mut Ui, width: f32) {
    let q = app.dash.search.to_ascii_lowercase();
    let mut open = None;
    let mut delete = None;
    for e in app.dash.attacks.entries.iter().rev() {
        if !q.is_empty() && !e.title.to_ascii_lowercase().contains(&q) {
            continue;
        }
        let run = &e.run;
        let card = crate::widgets::TaskCard::new(("intruder-attack-card", e.number), &e.title)
            .width(width)
            .selected(e.win.open)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(RichText::new(theme::icon::TRASH).size(14.0))
                                    .frame(false),
                            )
                            .on_hover_text("Delete task")
                            .clicked()
                        {
                            delete = Some(e.number);
                        }
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&e.title)
                                        .strong()
                                        .size(13.0)
                                        .color(theme::ink()),
                                )
                                .truncate()
                                .selectable(false),
                            );
                        });
                    });
                });
                ui.add(
                    egui::Label::new(
                        RichText::new(run.status_text())
                            .size(12.0)
                            .color(theme::ink_dim()),
                    )
                    .selectable(false),
                );
                if run.is_running()
                    && let (done, Some(total)) = run.progress()
                {
                    let frac = if total == 0 {
                        1.0
                    } else {
                        done as f32 / total as f32
                    };
                    ui.add(egui::ProgressBar::new(frac).desired_height(4.0));
                }
                ui.add(
                    egui::Label::new(
                        RichText::new(if e.saved {
                            "Saved to project file"
                        } else {
                            "Kept in memory"
                        })
                        .size(11.5)
                        .color(theme::ink_faint()),
                    )
                    .selectable(false),
                );
            });
        if card.clicked() {
            open = Some(e.number);
        }
    }
    if let Some(n) = delete {
        app.dash.attacks.delete(n);
    } else if let Some(n) = open
        && let Some(e) = app.dash.attacks.get_mut(n)
    {
        e.win.open = true;
    }
}

/// Settings > Tools > Intruder: "Behavior when closing result windows".
pub fn settings_panel(ui: &mut Ui, s: &mut CloseSettings) {
    ui.label(
        RichText::new("Behavior when closing result windows")
            .strong()
            .size(13.0)
            .color(theme::ink()),
    );
    ui.label(
        RichText::new(
            "Use these settings to control Intruder's behavior when closing result windows.",
        )
        .size(12.5)
        .color(theme::ink_dim()),
    );
    ui.add_space(4.0);
    ui.label(RichText::new("When closing attacks that are in progress:").size(12.5));
    for v in RunningClose::ALL {
        ui.radio_value(&mut s.running, v, v.label());
    }
    ui.add_space(4.0);
    ui.label(RichText::new("When closing finished attacks:").size(12.5));
    for v in FinishedClose::ALL {
        ui.radio_value(&mut s.finished, v, v.label());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net;

    fn settings(running: RunningClose, finished: FinishedClose) -> CloseSettings {
        CloseSettings { running, finished }
    }

    /// Each setting, for a running and a finished attack, in a project on
    /// disk and in a temporary one.
    #[test]
    fn close_step_follows_each_setting() {
        use CloseStep::{Apply, Ask};
        use Disposition as D;
        for on_disk in [true, false] {
            for finished in FinishedClose::ALL {
                let s = |r| settings(r, finished);
                assert_eq!(
                    close_step(true, s(RunningClose::Continue), on_disk),
                    Apply(D::Continue)
                );
                assert_eq!(
                    close_step(true, s(RunningClose::Delete), on_disk),
                    Apply(D::Discard)
                );
                assert_eq!(
                    close_step(true, s(RunningClose::Ask), on_disk),
                    Ask(Prompt::ContinueAttack)
                );
            }
            for running in RunningClose::ALL {
                let s = |f| settings(running, f);
                assert_eq!(
                    close_step(false, s(FinishedClose::Save), on_disk),
                    Apply(if on_disk {
                        D::SaveToProject
                    } else {
                        D::KeepInMemory
                    })
                );
                assert_eq!(
                    close_step(false, s(FinishedClose::Keep), on_disk),
                    Apply(D::KeepInMemory)
                );
                assert_eq!(
                    close_step(false, s(FinishedClose::Delete), on_disk),
                    Apply(D::Discard)
                );
                assert_eq!(
                    close_step(false, s(FinishedClose::Ask), on_disk),
                    Ask(Prompt::SaveAttack { can_save: on_disk })
                );
            }
        }
    }

    /// Burp's codes and defaults (CloseProbe.java: 3 and 4).
    #[test]
    fn codes_and_defaults_are_burps() {
        let d = CloseSettings::default();
        assert_eq!((d.running.code(), d.finished.code()), (3, 4));
        assert_eq!(
            d.to_project(),
            crate::project::ProjectIntruderClose::default()
        );
        for v in RunningClose::ALL {
            assert_eq!(RunningClose::from_code(v.code()), v);
        }
        for v in FinishedClose::ALL {
            assert_eq!(FinishedClose::from_code(v.code()), v);
        }
        assert_eq!(RunningClose::from_code(9), RunningClose::Ask);
        assert_eq!(FinishedClose::from_code(0), FinishedClose::Ask);
    }

    #[test]
    fn dont_ask_again_stores_the_answer() {
        let mut s = CloseSettings::default();
        remember(&mut s, Prompt::ContinueAttack, Disposition::Continue);
        assert_eq!(s.running, RunningClose::Continue);
        remember(&mut s, Prompt::ContinueAttack, Disposition::Discard);
        assert_eq!(s.running, RunningClose::Delete);
        let save = Prompt::SaveAttack { can_save: true };
        remember(&mut s, save, Disposition::SaveToProject);
        assert_eq!(s.finished, FinishedClose::Save);
        remember(&mut s, save, Disposition::KeepInMemory);
        assert_eq!(s.finished, FinishedClose::Keep);
        remember(&mut s, save, Disposition::Discard);
        assert_eq!(s.finished, FinishedClose::Delete);
        assert_eq!(
            s.running,
            RunningClose::Delete,
            "the other group is untouched"
        );
    }

    #[test]
    fn a_temporary_project_is_not_on_disk() {
        assert!(project_on_disk("/work/client.json"));
        assert!(!project_on_disk("/tmp/webprobe-temporary-5-6.json"));
        assert!(!project_on_disk(""));
    }

    #[test]
    fn target_text_drops_the_default_port() {
        assert_eq!(target_text("h.test", 443, true), "https://h.test");
        assert_eq!(target_text("h.test", 8080, false), "http://h.test:8080");
        assert_eq!(target_text("::1", 80, false), "http://[::1]");
    }

    pub(crate) fn finished_run(rows: usize) -> Arc<RunState> {
        let run = RunState::restored(
            crate::intruder::Template::parse("GET /?p=§1§ HTTP/1.1\r\nHost: h.test\r\n\r\n")
                .unwrap(),
            crate::intruder::AttackType::Sniper,
            ("h.test".into(), 80, false),
            Default::default(),
            (1..=rows)
                .map(|n| crate::intruder_run::ResultRow {
                    number: n,
                    payloads: vec![Some(format!("p{n}"))],
                    status: "200".into(),
                    length: 10,
                    request: format!("GET /?p=p{n} HTTP/1.1\r\n\r\n").into_bytes(),
                    response: Some(b"HTTP/1.1 200 OK\r\n\r\nok".to_vec()),
                    ..Default::default()
                })
                .collect(),
        );
        run.done.store(rows, Ordering::SeqCst);
        run
    }

    fn app_with_tab_attack(open: bool, running: bool) -> (App, Arc<RunState>) {
        let mut app = App::new(net::Shared::in_memory());
        let run = finished_run(2);
        run.running.store(running, Ordering::SeqCst);
        app.intr.target = "http://h.test".into();
        app.intr.attack_no = app.dash.attacks.next_number();
        app.intr.x.run = Some(Arc::clone(&run));
        app.intr.win.open = open;
        app.intr.win.row_sel = Some(2);
        (app, run)
    }

    /// A new attack moves the previous one into the history with its
    /// window as it was: open, or running in the background.
    #[test]
    fn a_new_attack_keeps_the_previous_one() {
        let (mut app, run) = app_with_tab_attack(true, false);
        assert!(crate::intruder_ui::archive_tab_attack(&mut app));
        assert!(app.intr.x.run.is_none());
        assert!(!app.intr.win.open);
        let e = &app.dash.attacks.entries[0];
        assert_eq!(e.number, 1);
        assert_eq!(e.title, "1. Intruder attack of http://h.test");
        assert!(Arc::ptr_eq(&e.run, &run));
        assert!(e.win.open && e.win.row_sel == Some(2) && !e.saved);
        assert_eq!(app.dash.attacks.next_number(), 2, "numbers go on");

        // Running with its window closed: kept too.
        let (mut app, _) = app_with_tab_attack(false, true);
        assert!(crate::intruder_ui::archive_tab_attack(&mut app));
        assert!(!app.dash.attacks.entries[0].win.open);
        assert!(app.dash.attacks.any_running());

        // Finished and closed: the next attack replaces it, as before.
        let (mut app, _) = app_with_tab_attack(false, false);
        assert!(!crate::intruder_ui::archive_tab_attack(&mut app));
        assert!(app.intr.x.run.is_some() && app.dash.attacks.entries.is_empty());
    }

    /// Closing the tab's window: each answer, and the dialog when asked.
    #[test]
    fn closing_the_tabs_window_applies_the_answer() {
        let (mut app, run) = app_with_tab_attack(true, true);
        app.proj.path = "/work/p.json".into();
        request_close(&mut app, CloseTarget::Tab(0), true);
        let p = app.dash.attacks.pending.expect("asks by default");
        assert_eq!(p.prompt, Prompt::ContinueAttack);
        assert!(app.intr.win.open, "the window stays open until answered");
        app.dash.attacks.pending = None;
        apply(&mut app, CloseTarget::Tab(0), Disposition::Continue);
        assert!(app.intr.x.run.is_none() && !app.intr.win.open);
        let e = &app.dash.attacks.entries[0];
        assert!(!e.win.open && !e.saved && !run.stop.load(Ordering::SeqCst));

        let (mut app, run) = app_with_tab_attack(true, true);
        apply(&mut app, CloseTarget::Tab(0), Disposition::Discard);
        assert!(app.dash.attacks.entries.is_empty() && app.intr.x.run.is_none());
        assert!(run.stop.load(Ordering::SeqCst), "a discarded attack stops");

        let (mut app, _) = app_with_tab_attack(true, false);
        app.dash.attacks.close.finished = FinishedClose::Save;
        app.proj.path = "/work/p.json".into();
        request_close(&mut app, CloseTarget::Tab(0), false);
        assert!(app.dash.attacks.pending.is_none());
        assert!(app.dash.attacks.entries[0].saved);

        // A temporary project: "Save my attack" keeps it in memory.
        let (mut app, _) = app_with_tab_attack(true, false);
        app.dash.attacks.close.finished = FinishedClose::Save;
        app.proj.path = "/tmp/webprobe-temporary-1-2.json".into();
        request_close(&mut app, CloseTarget::Tab(0), false);
        assert!(!app.dash.attacks.entries[0].saved);
    }

    /// A history window: Keep, Save, Discard; Dashboard delete stops it.
    #[test]
    fn history_windows_close_and_delete() {
        let mut app = App::new(net::Shared::in_memory());
        let run = finished_run(1);
        let n = app.dash.attacks.next_number();
        let mut e = AttackEntry::new(n, title(n, "http://h.test"), Arc::clone(&run), false);
        e.win.open = true;
        app.dash.attacks.push(e);
        apply(
            &mut app,
            CloseTarget::History(n),
            Disposition::SaveToProject,
        );
        let e = app.dash.attacks.get_mut(n).unwrap();
        assert!(e.saved && !e.win.open);
        e.win.open = true;
        apply(&mut app, CloseTarget::History(n), Disposition::KeepInMemory);
        assert!(!app.dash.attacks.get_mut(n).unwrap().saved);
        run.running.store(true, Ordering::SeqCst);
        app.dash.attacks.delete(n);
        assert!(app.dash.attacks.entries.is_empty());
        assert!(run.stop.load(Ordering::SeqCst));
    }

    /// Saved attacks go into the project file and come back; in-memory ones
    /// do not. The close settings round trip too.
    #[test]
    fn saved_attacks_round_trip_through_the_project() {
        let mut app = App::new(net::Shared::in_memory());
        for (rows, saved) in [(3, true), (1, false)] {
            let n = app.dash.attacks.next_number();
            app.dash.attacks.push(AttackEntry::new(
                n,
                title(n, "http://h.test"),
                finished_run(rows),
                saved,
            ));
        }
        app.dash.attacks.close = settings(RunningClose::Continue, FinishedClose::Keep);
        let data = crate::project_io::project_snapshot(&mut app);
        assert_eq!(data.intruder_attacks.len(), 1);
        let text = serde_json::to_string(&data).unwrap();
        let data: crate::project::ProjectData = serde_json::from_str(&text).unwrap();

        let mut fresh = App::new(net::Shared::in_memory());
        crate::project_io::apply_project(&mut fresh, &data, true);
        let h = &mut fresh.dash.attacks;
        assert_eq!(
            h.close,
            settings(RunningClose::Continue, FinishedClose::Keep)
        );
        assert_eq!(h.entries.len(), 1);
        let e = &h.entries[0];
        assert_eq!(
            (e.number, e.title.as_str()),
            (1, "1. Intruder attack of http://h.test")
        );
        assert!(e.saved && !e.win.open && !e.run.is_running());
        assert_eq!(e.run.target, ("h.test".to_string(), 80, false));
        assert_eq!(
            e.run.template.marked_text(),
            "GET /?p=§1§ HTTP/1.1\r\nHost: h.test\r\n\r\n"
        );
        let rows = e.run.snapshot_rows();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[2].payloads, vec![Some("p3".to_string())]);
        assert_eq!(
            rows[2].response.as_deref(),
            Some(&b"HTTP/1.1 200 OK\r\n\r\nok"[..])
        );
        assert!(
            h.next_number() > 1,
            "new attacks number after the saved ones"
        );
    }

    /// A project written before #1253 has neither field: it loads with an
    /// empty history and Burp's default (ask) settings, and opening it ends
    /// the previous session's attacks.
    #[test]
    fn an_older_project_loads_without_the_fields() {
        let mut value = serde_json::to_value(crate::project::ProjectData::default()).unwrap();
        let obj = value.as_object_mut().unwrap();
        obj.remove("intruder_attacks");
        obj.remove("intruder_close");
        let old: crate::project::ProjectData = serde_json::from_value(value).unwrap();
        assert!(old.intruder_attacks.is_empty() && old.intruder_close.is_none());

        let mut app = App::new(net::Shared::in_memory());
        let run = finished_run(1);
        run.running.store(true, Ordering::SeqCst);
        app.dash
            .attacks
            .push(AttackEntry::new(7, title(7, "x"), Arc::clone(&run), false));
        app.dash.attacks.close = settings(RunningClose::Delete, FinishedClose::Delete);
        crate::project_io::apply_project(&mut app, &old, true);
        assert!(app.dash.attacks.entries.is_empty());
        assert!(run.stop.load(Ordering::SeqCst));
        assert_eq!(app.dash.attacks.close, CloseSettings::default());
    }
}
