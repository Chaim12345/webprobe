// Split from ui.rs (L5, issue #35). Item bodies unchanged; visibility
// promoted to pub(crate) where siblings across the split need access.

use super::*;
use crate::dialog::WindowExt as _;
use crate::site_map::Items;
use crate::site_rows::{SITE_KEY_CRAWL, site_key};
use crate::view_menu::ViewMenu;
use webprobe_core::history::Which;

/// Discover: WebProbe's own learning page (Burp's Discover tab slot). It
/// scrolls, so the checklist and its buttons stay reachable in a short
/// window (#380).
pub(crate) fn discover(app: &mut App, ui: &mut Ui) {
    egui::ScrollArea::vertical()
        .id_salt("discover_tab")
        .auto_shrink([false, false])
        .show(ui, |ui| discover_body(app, ui));
}

fn discover_body(app: &mut App, ui: &mut Ui) {
    let r = ui.available_rect_before_wrap();
    let hero = egui::Rect::from_min_size(r.min, egui::vec2(r.width(), 300.0_f32.min(r.height())));
    ui.painter().rect_filled(hero, 0.0, c(0x14102A));
    let hero_text = ui.scope_builder(
        egui::UiBuilder::new().max_rect(hero.shrink2(egui::vec2(r.width() * 0.3, 80.0))),
        |ui| {
            ui.label(
                RichText::new("WebProbe")
                    .size(44.0)
                    .strong()
                    .color(egui::Color32::WHITE),
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("Intercept, replay, fuzz and audit HTTP traffic from one window.")
                    .size(18.0)
                    .color(egui::Color32::WHITE),
            );
        },
    );
    // The hero is painted, not allocated: step below it from wherever the
    // text scope ended, so the cards sit right under the banner.
    ui.add_space((hero.bottom() - hero_text.response.rect.bottom()).max(0.0) + 24.0);
    // Each card is a control that does what it names (#272).
    let mut picked = None;
    // Wrapped, so a narrow window moves a card to the next line instead of
    // widening the page past the window (that pushed the setup panel's
    // Hide button off the right edge, #1639).
    ui.with_layout(
        egui::Layout::left_to_right(egui::Align::Min).with_main_wrap(true),
        |ui| {
            for (i, (glyph, title, sub)) in [
                (
                    theme::icon::BOOK_OPEN,
                    "Documentation",
                    "WebProbe's own guides: customizing, headless runs, team server",
                ),
                (
                    theme::icon::BOOK_OPEN,
                    "Burp Suite documentation",
                    "For the tools WebProbe shares with Burp (opens the browser)",
                ),
                (
                    theme::icon::KEYBOARD,
                    "Keyboard shortcuts",
                    "Settings > Hotkeys",
                ),
                (theme::icon::TERMINAL, "Command palette", "Ctrl+Shift+K"),
            ]
            .into_iter()
            .enumerate()
            {
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Min), |ui| {
                    ui.add_space(40.0);
                    ui.label(RichText::new(glyph).size(28.0).color(theme::ink_dim()));
                    ui.vertical(|ui| {
                        if ui
                            .link(RichText::new(title).strong().size(13.0).color(theme::ink()))
                            .clicked()
                        {
                            picked = Some(i);
                        }
                        ui.label(RichText::new(sub).size(12.0).color(theme::ink_faint()));
                    });
                    ui.add_space(60.0);
                });
            }
        },
    );
    match picked {
        Some(0) => crate::help_guides::open(ui.ctx(), 0),
        Some(1) => ui.ctx().open_url(egui::OpenUrl::new_tab(
            "https://portswigger.net/burp/documentation/desktop",
        )),
        Some(2) => {
            app.shell.settings_help = crate::ui::SettingsPane::Hotkeys;
            app.shell.settings_open = true;
        }
        Some(3) => {
            app.shell.palette.open = true;
            app.shell.palette.query.clear();
            app.shell.palette.sel = 0;
        }
        _ => {}
    }
    // The first-run setup checklist lives here, under the learning cards
    // (Burp's Dashboard has none).
    ui.add_space(16.0);
    if !app.shell.onboarding_hidden && crate::onboarding::panel(app, ui) {
        app.shell.onboarding_hidden = true;
    }
}

pub(crate) fn dashboard(app: &mut App, ui: &mut Ui) {
    // Burp's Dashboard (live 52685 reference): optional "Task execution is
    // paused" banner, a Tasks rail on the left (New scan / New live task,
    // filter + search, one card per task) and the selected task on the right
    // with Summary | Audit items | Issues | Event log | Logger | Audit log.
    // #1313: task execution is paused by the button below or at start-up
    // (the live audit and the scan tasks are held either way).
    let live_on = !webprobe_core::tasks::engine_paused(&app.shared);
    if !live_on {
        let r = ui.available_rect_before_wrap();
        let band = egui::Rect::from_min_size(
            r.min - egui::vec2(10.0, 10.0),
            egui::vec2(r.width() + 20.0, 28.0),
        );
        ui.painter().rect_filled(band, 0.0, c(0xEBF1F6));
        ui.scope_builder(egui::UiBuilder::new().max_rect(band), |ui| {
            ui.horizontal_centered(|ui| {
                ui.add_space(band.width() / 2.0 - 120.0);
                ui.label(
                    RichText::new("Task execution is paused")
                        .size(13.5)
                        .color(theme::ink()),
                );
                ui.add_space(14.0);
                if ui.button(RichText::new("Resume").strong()).clicked() {
                    // Resumes the scan tasks too, not only the live audit.
                    webprobe_core::tasks::set_task_execution_paused(&app.shared, false);
                }
            });
        });
        ui.add_space(22.0);
    } else {
        // #1324 D: responses the live crawl queued while task execution was
        // paused are processed once it runs again (whichever control
        // resumed it).
        if !app.shared.crawl.progress.lock().queued.is_empty() {
            let shared = app.shared.clone();
            webprobe_core::util::spawn_contained("crawl-queue", move || {
                crate::net::crawl_drain_queue(&shared);
                shared.wake();
            });
        }
    }

    // Shared until an issue changes: this was a clone of the list per frame.
    let all_issues = app.shared.issues.snapshot();
    let counts = |pred: &dyn Fn(&crate::scan::ScanIssue) -> bool| -> [usize; 4] {
        let mut v = [0usize; 4];
        for i in all_issues.iter().filter(|i| !i.false_positive && pred(i)) {
            v[match i.sev.as_str() {
                "high" => 0,
                "medium" => 1,
                "low" => 2,
                _ => 3,
            }] += 1;
        }
        v
    };
    let scan_total = app.shared.scan.run().total.load(Ordering::SeqCst);
    let busy = app.shared.scan.is_busy();
    let has_active = scan_total > 0 || busy;
    // The selection is a DashCard: a fixed live card, or a queued task's
    // engine id (DashCard::Task).
    let task_list: Vec<crate::tasks::ScanTask> = (app.shared.tasks.lock().iter())
        .map(|t| t.listed())
        .collect();
    let issue_owners = crate::scan::issue_owners(&app.shared);
    let card_owns =
        |card: crate::dash_view::DashCard, issue: u64| match (card, issue_owners.get(&issue)) {
            (crate::dash_view::DashCard::Audit, None) => true,
            (crate::dash_view::DashCard::Direct, Some(0)) => true,
            (crate::dash_view::DashCard::Task(c), Some(task)) => c == *task,
            _ => false,
        };
    let card_task = |sel: crate::dash_view::DashCard| -> Option<&crate::tasks::ScanTask> {
        match sel {
            crate::dash_view::DashCard::Task(id) => task_list.iter().find(|x| x.id == id),
            _ => None,
        }
    };
    if (app.dash.task == crate::dash_view::DashCard::Direct
        && !(has_active && app.shared.scan.direct.load(Ordering::SeqCst)))
        || (matches!(app.dash.task, crate::dash_view::DashCard::Task(_))
            && card_task(app.dash.task).is_none())
    {
        app.dash.task = crate::dash_view::DashCard::Audit;
    }

    // The agent build has a third button in the Tasks header; at Burp's
    // rail width it ran under the icons on the right.
    let rail_w = if cfg!(feature = "agent") {
        428.0
    } else {
        390.0
    };
    egui_extras::StripBuilder::new(ui)
        .size(egui_extras::Size::exact(rail_w))
        .size(egui_extras::Size::remainder())
        .horizontal(|mut strip| {
            // ---------------- Tasks rail ----------------
            strip.cell(|ui| {
                let r = ui.max_rect();
                ui.painter().vline(
                    r.right(),
                    r.y_range(),
                    egui::Stroke::new(1.0, theme::line()),
                );
                ui.horizontal(|ui| {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("Tasks")
                            .strong()
                            .size(15.0)
                            .color(theme::ink()),
                    );
                    ui.add_space(8.0);
                    let orange = |t: &str| {
                        egui::Button::new(RichText::new(t).strong().color(egui::Color32::WHITE))
                            .fill(theme::accent_strong())
                            // Three buttons share the header in agent
                            // builds: each is as wide as its label.
                            .min_size(egui::vec2(
                                if cfg!(feature = "agent") { 0.0 } else { 90.0 },
                                24.0,
                            ))
                    };
                    if ui.add(orange("New scan")).clicked() {
                        app.dash.new_scan_open = true;
                    }
                    if ui
                        .add(orange("New live task"))
                        .on_hover_text("Add a live audit or live passive crawl")
                        .clicked()
                    {
                        // #1028: Burp's dialog, not a switch on the built-in task.
                        app.dash.new_live = crate::live_task_ui::draft();
                        app.dash.new_live_scope = 0;
                        app.dash.new_live_custom.clear();
                        app.dash.new_live_pool = None;
                        app.dash.new_live_existing = None;
                        app.dash.new_live_open = true;
                    }
                    #[cfg(feature = "agent")]
                    if ui
                        .add(orange("New agent task"))
                        .on_hover_text("Start an agent task (goal + scope; default budgets)")
                        .clicked()
                    {
                        app.dash.new_agent_goal.clear();
                        app.dash.new_agent_scope.clear();
                        app.dash.new_agent_open = true;
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(8.0);
                        let _ = ui
                            .add(
                                egui::Button::new(RichText::new(theme::icon::QUESTION).size(16.0))
                                    .frame(false),
                            )
                            .on_hover_text("Help: see Discover > Documentation");
                        if ui
                            .add(
                                egui::Button::new(RichText::new(theme::icon::GEAR).size(16.0))
                                    .frame(false),
                            )
                            .on_hover_text("Scanner settings")
                            .clicked()
                        {
                            app.tab = Tab::Scanner;
                        }
                        let glyph = if live_on {
                            theme::icon::PAUSE_CIRCLE
                        } else {
                            theme::icon::PLAY_CIRCLE
                        };
                        if ui
                            .add(egui::Button::new(RichText::new(glyph).size(16.0)).frame(false))
                            .on_hover_text(if live_on {
                                "Pause task execution"
                            } else {
                                "Resume task execution"
                            })
                            .clicked()
                        {
                            // #1433: as in Burp, the button pauses task
                            // execution: running scan tasks are held too.
                            webprobe_core::tasks::set_task_execution_paused(&app.shared, live_on);
                        }
                    });
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!("{}  Filter", theme::icon::FUNNEL))
                            .size(12.5)
                            .color(theme::ink_dim()),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(8.0);
                        ui.add(
                            egui::TextEdit::singleline(&mut app.dash.search)
                                .hint_text("Search")
                                .desired_width(140.0),
                        );
                    });
                });
                ui.add_space(8.0);
                // Task cards, newest first.
                let mut cards: Vec<(crate::dash_view::DashCard, String, String, bool)> = Vec::new();
                for t in task_list.iter().rev() {
                    let progress = match (t.state, t.total) {
                        (crate::tasks::TaskState::Running, Some(n)) => {
                            format!("Auditing: {} of {n} items", t.done)
                        }
                        // #1428: each running task's own run, since tasks
                        // run side by side.
                        (crate::tasks::TaskState::Running, None) => (app
                            .shared
                            .scan
                            .task_run(t.id))
                        .map_or_else(|| "Crawling and auditing".into(), |r| r.progress_text()),
                        (s, Some(n)) => format!("{}: {} of {n} items", s.label(), t.done),
                        (s, None) => s.label().to_string(),
                    };
                    cards.push((
                        crate::dash_view::DashCard::Task(t.id),
                        format!("{}. {}", t.id + 2, t.name),
                        progress,
                        false,
                    ));
                }
                if has_active && app.shared.scan.direct.load(Ordering::SeqCst) {
                    let done = app.shared.scan.run().done.load(Ordering::SeqCst);
                    cards.push((
                        crate::dash_view::DashCard::Direct,
                        format!(
                            "{}. Active scan",
                            app.shared.ids.next_task.load(Ordering::SeqCst) + 2
                        ),
                        if busy {
                            format!("Auditing: {done} of {scan_total} requests")
                        } else {
                            format!("Finished: {done} requests")
                        },
                        false,
                    ));
                }
                cards.push((
                    crate::dash_view::DashCard::Audit,
                    "2. Live audit from Proxy (all traffic)".into(),
                    "Audit checks - passive".into(),
                    true,
                ));
                cards.push((
                    crate::dash_view::DashCard::Crawl,
                    "1. Live passive crawl from Proxy (all traffic)".into(),
                    "Add links. Add item itself, same domain and URLs in suite scope.".into(),
                    true,
                ));
                let q = app.dash.search.to_ascii_lowercase();
                for (id, title, sub, capturing) in cards {
                    if !q.is_empty() && !title.to_ascii_lowercase().contains(&q) {
                        continue;
                    }
                    let sel = app.dash.task == id;
                    // The card's click area sits under the menu and pause
                    // buttons (crate::widgets::TaskCard).
                    let card = crate::widgets::TaskCard::new(("dash-card", id), &title)
                        .selected(sel)
                        .width(rail_w - 46.0)
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        // Buttons first (right to left), then the title in what
                                        // is left, truncated, so a long URL never runs under them.
                                        let title_label = |ui: &mut Ui| {
                                            ui.with_layout(
                                                egui::Layout::left_to_right(egui::Align::Center),
                                                |ui| {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(&title)
                                                                .strong()
                                                                .size(13.0)
                                                                .color(theme::ink()),
                                                        )
                                                        .truncate()
                                                        .selectable(false),
                                                    );
                                                },
                                            );
                                        };
                                        // Per-task pause and menu (Burp: pause/resume, view details).
                                        let flag = match id {
                                            crate::dash_view::DashCard::Crawl => {
                                                Some(&app.shared.crawl.capture)
                                            }
                                            crate::dash_view::DashCard::Audit => {
                                                Some(&app.shared.scan_cfg.enabled)
                                            }
                                            _ => None,
                                        };
                                        if let Some(t) = card_task(id) {
                                            // A scan task: pause/resume, cancel, remove.
                                            let (tid, state) = (t.id, t.state);
                                            ui.menu_button(
                                                RichText::new(theme::icon::DOTS_THREE_VERTICAL)
                                                    .size(14.0),
                                                |ui| {
                                                    if state == crate::tasks::TaskState::Paused {
                                                        if ui.button("Resume task").clicked() {
                                                            crate::tasks::resume(&app.shared, tid);
                                                            ui.close();
                                                        }
                                                    } else if ui
                                                        .add_enabled(
                                                            state.is_open(),
                                                            egui::Button::new("Pause task"),
                                                        )
                                                        .clicked()
                                                    {
                                                        crate::tasks::pause(&app.shared, tid);
                                                        ui.close();
                                                    }
                                                    if ui
                                                        .add_enabled(
                                                            state.is_open(),
                                                            egui::Button::new("Cancel task"),
                                                        )
                                                        .clicked()
                                                    {
                                                        crate::tasks::cancel(&app.shared, tid);
                                                        ui.close();
                                                    }
                                                    if ui
                                                        .add_enabled(
                                                            !state.is_open(),
                                                            egui::Button::new("Delete task"),
                                                        )
                                                        .clicked()
                                                    {
                                                        crate::tasks::remove(&app.shared, tid);
                                                        ui.close();
                                                    }
                                                },
                                            );
                                            if state.is_open() {
                                                let paused =
                                                    state == crate::tasks::TaskState::Paused;
                                                let glyph = if paused {
                                                    theme::icon::PLAY_CIRCLE
                                                } else {
                                                    theme::icon::PAUSE_CIRCLE
                                                };
                                                if ui
                                                    .add(
                                                        egui::Button::new(
                                                            RichText::new(glyph).size(14.0),
                                                        )
                                                        .frame(false),
                                                    )
                                                    .on_hover_text(if paused {
                                                        "Resume"
                                                    } else {
                                                        "Pause"
                                                    })
                                                    .clicked()
                                                {
                                                    if paused {
                                                        crate::tasks::resume(&app.shared, tid);
                                                    } else {
                                                        crate::tasks::pause(&app.shared, tid);
                                                    }
                                                }
                                            }
                                            // An agent task is not saved with the
                                            // project, so a new name would not last.
                                            if !matches!(t.kind, crate::tasks::TaskKind::Agent(_))
                                                && ui
                                                    .add(
                                                        egui::Button::new(
                                                            RichText::new(
                                                                theme::icon::PENCIL_SIMPLE,
                                                            )
                                                            .size(14.0),
                                                        )
                                                        .frame(false),
                                                    )
                                                    .on_hover_text("Rename task")
                                                    .clicked()
                                            {
                                                app.dash.rename = Some((tid, t.name.clone()));
                                            }
                                            title_label(ui);
                                            return;
                                        }
                                        let running =
                                            flag.map(|f| f.load(Ordering::SeqCst)).unwrap_or(busy);
                                        ui.menu_button(
                                            RichText::new(theme::icon::DOTS_THREE_VERTICAL)
                                                .size(14.0),
                                            |ui| {
                                                if let Some(f) = flag {
                                                    if ui
                                                        .button(if running {
                                                            "Pause task"
                                                        } else {
                                                            "Resume task"
                                                        })
                                                        .clicked()
                                                    {
                                                        f.store(!running, Ordering::SeqCst);
                                                        ui.close();
                                                    }
                                                } else if ui
                                                    .add_enabled(
                                                        busy,
                                                        egui::Button::new("Stop scan"),
                                                    )
                                                    .clicked()
                                                {
                                                    app.shared
                                                        .scan
                                                        .run()
                                                        .stop
                                                        .store(true, Ordering::SeqCst);
                                                    ui.close();
                                                }
                                                if ui.button("View details").clicked() {
                                                    app.dash.task = id;
                                                    ui.close();
                                                }
                                            },
                                        );
                                        let glyph = if running {
                                            theme::icon::PAUSE_CIRCLE
                                        } else {
                                            theme::icon::PLAY_CIRCLE
                                        };
                                        if ui
                                            .add(
                                                egui::Button::new(RichText::new(glyph).size(14.0))
                                                    .frame(false),
                                            )
                                            .on_hover_text(if running { "Pause" } else { "Resume" })
                                            .clicked()
                                        {
                                            match flag {
                                                Some(f) => f.store(!running, Ordering::SeqCst),
                                                None => app
                                                    .shared
                                                    .scan
                                                    .run()
                                                    .stop
                                                    .store(true, Ordering::SeqCst),
                                            }
                                        }
                                        title_label(ui);
                                    },
                                );
                            });
                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&sub).size(12.5).color(theme::ink_dim()),
                                )
                                .wrap()
                                .selectable(false),
                            );
                            if capturing {
                                ui.add_space(4.0);
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new("Capturing")
                                            .size(12.5)
                                            .color(theme::ink_dim()),
                                    );
                                    ui.add_space(10.0);
                                    if id == crate::dash_view::DashCard::Audit {
                                        let mut on =
                                            app.shared.scan_cfg.enabled.load(Ordering::SeqCst);
                                        if ui.add(crate::history_filter::toggle(&mut on)).changed()
                                        {
                                            app.shared.scan_cfg.enabled.store(on, Ordering::SeqCst);
                                        }
                                    } else {
                                        let mut on =
                                            app.shared.crawl.capture.load(Ordering::SeqCst);
                                        if ui.add(crate::history_filter::toggle(&mut on)).changed()
                                        {
                                            app.shared.crawl.capture.store(on, Ordering::SeqCst);
                                        }
                                    }
                                });
                            }
                            if id != crate::dash_view::DashCard::Crawl {
                                ui.add_space(4.0);
                                // Each card counts its own findings: a
                                // scan task's, the direct scan's, or (the
                                // live audit) what no scan reported.
                                let v = counts(&|i| card_owns(id, i.id));
                                ui.horizontal(|ui| {
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            // Right to left: Information first, so High reads first.
                                            for sev in
                                                crate::widgets::Severity::ALL.into_iter().rev()
                                            {
                                                ui.add(crate::widgets::SeverityBadge::new(
                                                    sev,
                                                    v[sev as usize],
                                                ));
                                            }
                                            ui.label(
                                                RichText::new("Issues:")
                                                    .size(12.5)
                                                    .color(theme::ink_dim()),
                                            );
                                        },
                                    );
                                });
                            }
                        });
                    if card.clicked() {
                        app.dash.task = id;
                    }
                }
                crate::live_task_ui::cards(app, ui, rail_w - 46.0);
                crate::intruder_history::cards(app, ui, rail_w - 46.0);
            });
            // ---------------- Selected task ----------------
            strip.cell(|ui| {
                let task_title;
                let title = match app.dash.task {
                    crate::dash_view::DashCard::Crawl => {
                        "1. Live passive crawl from Proxy (all traffic)"
                    }
                    crate::dash_view::DashCard::Direct => {
                        task_title = format!(
                            "{}. Active scan",
                            app.shared.ids.next_task.load(Ordering::SeqCst) + 2
                        );
                        task_title.as_str()
                    }
                    sel @ crate::dash_view::DashCard::Task(_) => {
                        task_title = card_task(sel)
                            .map(|t| {
                                webprobe_core::util::plurals(format!(
                                    "{}. {} \u{2014} {}, {} issue(s)",
                                    t.id + 2,
                                    t.name,
                                    t.state.label(),
                                    t.issues_found
                                ))
                            })
                            .unwrap_or_default();
                        task_title.as_str()
                    }
                    crate::dash_view::DashCard::Audit => "2. Live audit from Proxy (all traffic)",
                };
                ui.horizontal(|ui| {
                    ui.add_space(14.0);
                    ui.label(
                        RichText::new(theme::icon::CARET_LEFT)
                            .size(16.0)
                            .color(theme::ink_dim()),
                    );
                    ui.add_space(8.0);
                    ui.label(RichText::new(title).strong().size(15.0).color(theme::ink()));
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.add_space(12.0);
                    // #1324: Burp's live crawl task has one sub-tab
                    // (Summary); a stale index falls back to Summary.
                    app.dash.sub = crate::dash_view::task_sub(app.dash.task, app.dash.sub);
                    if let Some(v) = crate::msgpane::underline_tabs(
                        ui,
                        &crate::dash_view::task_tabs(app.dash.task),
                        app.dash.sub,
                        13.0,
                    ) {
                        app.dash.sub = v;
                    }
                });
                let r = ui.cursor();
                ui.painter().hline(
                    ui.max_rect().x_range(),
                    r.top(),
                    egui::Stroke::new(1.0, theme::line()),
                );
                ui.add_space(10.0);
                match app.dash.sub {
                    0 => {
                        // #1324: Burp's live passive crawl task has one
                        // sub-tab, its Summary with the crawl's panels.
                        if app.dash.task == crate::dash_view::DashCard::Crawl {
                            crawl_summary(app, ui);
                        } else if let Some(t) = agent_task_selected(app) {
                            // F-22 D2: the agent card body.
                            #[cfg(feature = "agent")]
                            crate::agent_card::agent_panel(app, ui, &t);
                            #[cfg(not(feature = "agent"))]
                            let _ = t;
                        } else {
                            let own: Vec<_> = all_issues
                                .iter()
                                .filter(|i| card_owns(app.dash.task, i.id))
                                .collect();
                            dashboard_summary(app, ui, &own)
                        }
                    }
                    1 => {
                        // #578: Audit items are the selected task's items:
                        // the crawl card captured everything, the live
                        // audit (and direct scan) audited rows, a queued
                        // task its own items or seed URLs.
                        let card = app.dash.task;
                        // #1031: Burp's phase, insertion point and time columns,
                        // and the selected row's base request, base response
                        // and insertion points below the table.
                        let records =
                            webprobe_core::scan::audit_record::AuditRecords::of(&app.shared);
                        let cols = [
                            table::Column::new("#", 50.0),
                            table::Column::new("Host", 200.0),
                            table::Column::new("Method", 70.0),
                            table::Column::new("URL", 320.0),
                            table::Column::new("Status", 70.0),
                            table::Column::new("Passive phases", 105.0),
                            table::Column::new("Active phases", 100.0),
                            table::Column::new("JavaScript phases", 125.0),
                            table::Column::new("Insertion points", 115.0),
                            table::Column::new("Scanned insertion points", 165.0),
                            table::Column::new("Start time", 150.0),
                            table::Column::new("End time", 150.0),
                        ];
                        let mut st = app.dash.items_table.clone();
                        // Copied and sorted once per change of the history,
                        // the card, the sort, or (sorted by phase) a phase.
                        let history = &app.shared.history;
                        let listed = card_task(card).is_some();
                        let phases = (st.sort_col >= 5).then(|| records.revision());
                        let key = crate::dash_view::ItemsKey {
                            stamp: history.stamp(),
                            shown_edits: history.shown_edits(),
                            card,
                            listed,
                            phases,
                            sort: (st.sort_col, st.sort_asc),
                        };
                        let rows = app.dash.items_rows.rows_for(key, || {
                            let task_rows = task_rows(&app.shared.tasks.lock(), card);
                            let mut rows = history.newest(Which::Proxied, 2000, |e| {
                                card_row_matches(card, &task_rows, e)
                            });
                            table::sort_rows(&mut rows, &st, |e, col| match col {
                                0 => format!("{:020}", e.id),
                                1 => history_host(e),
                                2 => e.method.clone(),
                                3 => e.path.clone(),
                                4 => e.status.clone(),
                                _ => audit_sort_key(&records.get(e.id).unwrap_or_default(), col),
                            });
                            rows
                        });
                        if app
                            .dash
                            .items_sel
                            .is_some_and(|id| !rows.iter().any(|e| e.id == id))
                        {
                            app.dash.items_sel = None;
                        }
                        table::keyboard_select(
                            ui.ctx(),
                            &rows[..],
                            &mut app.dash.items_sel,
                            &mut st,
                            20,
                            |e| e.id,
                        );
                        let selected = app.dash.items_sel;
                        let mut clicked = None;
                        let full = ui.available_height();
                        let h = if selected.is_some() { full * 0.5 } else { full };
                        let view = st.view();
                        table::table_body(
                            ui,
                            "dash_items",
                            &cols,
                            &rows,
                            &mut st,
                            19.0,
                            h,
                            &mut |e, ui| {
                                let rect = ui.max_rect();
                                if selected == Some(e.id) {
                                    ui.painter().rect_filled(rect, 0.0, theme::selection_bg());
                                }
                                let record = records.get(e.id).unwrap_or_default();
                                let mut cells = vec![
                                    (0, e.id.to_string(), None),
                                    (1, history_host(e), None),
                                    (2, e.method.clone(), None),
                                    (3, e.path.clone(), None),
                                    (4, e.status.clone(), None),
                                ];
                                cells.extend(
                                    (AUDIT_RECORD_COL..)
                                        .zip(audit_record_cells(&record))
                                        .map(|(col, text)| (col, text, None)),
                                );
                                table::cells(ui, &cols, &view, 19.0, &cells);
                                let item = ui.interact(
                                    rect,
                                    ui.scope_id().with(("dash_item", e.id)),
                                    egui::Sense::click(),
                                );
                                item.context_menu(table::copy_menu);
                                if item.clicked() {
                                    clicked = Some(e.id);
                                }
                            },
                        );
                        app.dash.items_table = st;
                        if let Some(id) = clicked {
                            app.dash.items_sel = (selected != Some(id)).then_some(id);
                        }
                        if let Some(e) = app
                            .dash
                            .items_sel
                            .and_then(|id| rows.iter().find(|e| e.id == id))
                        {
                            audit_item_panes(ui, e, records.get(e.id));
                        }
                    }
                    2 => {
                        // The task's own findings, like its card.
                        let own: std::collections::HashSet<u64> = all_issues
                            .iter()
                            .filter(|i| card_owns(app.dash.task, i.id))
                            .map(|i| i.id)
                            .collect();
                        scanner_of(app, ui, Some(&own))
                    }
                    3 => {
                        let (card, view) = (Some(app.dash.task), &mut app.dash.events);
                        super::event_log_table(ui, "dash_events", &app.shared, card, view);
                    }
                    5 => audit_log_tab(app, ui),
                    6 => crate::crawl_live_ui::show(app, ui),
                    _ => {
                        let task = match app.dash.task {
                            crate::dash_view::DashCard::Task(id) => Some(id),
                            _ => None,
                        };
                        logger_view_of(app, ui, task)
                    }
                }
            });
        });

    crate::live_task_ui::dialog(app, ui.ctx());
    audit_comment_dialog(app, ui.ctx());
    rename_task_dialog(app, ui.ctx());
    if app.dash.new_scan_open {
        let mut open = true;
        crate::dialog::window("New scan").default_pos(crate::theme::window_pos(ui.ctx()))
            .default_width(560.0)
            .show_dialog_buttons(ui.ctx(), &mut open, app, |ui, app| {
                ui.label(RichText::new("Scan details").strong().size(14.0));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Scan type").size(12.5).color(theme::ink()));
                    ui.radio_value(&mut app.dash.new_scan_type, 0, "Crawl and audit");
                    ui.radio_value(&mut app.dash.new_scan_type, 2, "Crawl");
                    ui.radio_value(&mut app.dash.new_scan_type, 1, "Audit selected items");
                    ui.radio_value(&mut app.dash.new_scan_type, 3, "API-only scan");
                });
                ui.add_space(4.0);
                let api_scan = app.dash.new_scan_type == 3;
                if api_scan {
                    ui.label(RichText::new("API definition (OpenAPI or Swagger JSON/YAML, Postman collection, SOAP WSDL, or curl commands)").size(12.5).color(theme::ink_dim()));
                    crate::file_chooser::path_field(ui, "new_scan_api", &mut app.dash.new_scan_api_path, "/path/to/openapi.json", 520.0, crate::file_chooser::Mode::Open);
                    ui.label(RichText::new("Base URL (optional; replaces the definition's server)").size(12.5).color(theme::ink_dim()));
                    ui.add(egui::TextEdit::singleline(&mut app.dash.new_scan_api_base).hint_text("https://api.example.com/v1").desired_width(520.0));
                    let (def, base) = (app.dash.new_scan_api_path.clone(), app.dash.new_scan_api_base.clone());
                    crate::api_workbench_ui::show(ui, &mut app.dash.api, &def, &base);
                } else {
                    ui.label(RichText::new("URLs to scan").size(12.5).color(theme::ink_dim()));
                    // #1027: no example host, so nothing is scanned by accident.
                    crate::dialog::long_text(ui, "new_scan_urls", &mut app.dash.new_scan_urls, 4, 10, 520.0);
                }
                ui.add_space(8.0);
                // #1027: Burp's Protocol settings, HTTP & HTTPS by default.
                ui.label(RichText::new("Protocol settings").strong().size(14.0));
                ui.horizontal(|ui| {
                    ui.radio_value(&mut app.dash.new_scan_both_protocols, true, "Scan using HTTP & HTTPS");
                    ui.radio_value(&mut app.dash.new_scan_both_protocols, false, "Scan using my specified protocols");
                });
                ui.add_space(8.0);
                ui.label(RichText::new("Scan scope").strong().size(14.0));
                ui.label(RichText::new("Excluded URL prefixes").size(12.5).color(theme::ink_dim()));
                crate::dialog::long_text(ui, "new_scan_exclude", &mut app.dash.new_scan_exclude, 2, 6, 520.0)
                    .on_hover_text("One per line. The crawl never requests a URL that starts with one of these; a prefix starting with / matches the path on any host.");
                ui.add_space(8.0);
                // #1154: credentials for the site's login form.
                ui.label(RichText::new("Application login").strong().size(14.0));
                egui::Grid::new(egui::Id::unique("new_scan_login")).num_columns(2).show(ui, |ui| {
                    ui.label(RichText::new("Username").size(12.5).color(theme::ink_dim()));
                    ui.add(egui::TextEdit::singleline(&mut app.dash.new_scan_login_user).desired_width(260.0));
                    ui.end_row();
                    ui.label(RichText::new("Password").size(12.5).color(theme::ink_dim()));
                    ui.add(egui::TextEdit::singleline(&mut app.dash.new_scan_login_pass).password(true).desired_width(260.0));
                    ui.end_row();
                    ui.label(RichText::new("Session cookies").size(12.5).color(theme::ink_dim()));
                    ui.add(egui::TextEdit::singleline(&mut app.dash.new_scan_cookies).password(true).hint_text("sid=…; csrf=…").desired_width(260.0))
                        .on_hover_text("Cookies of a session you already have, as in a Cookie header. The crawl, its browser and the audit use them on each start URL's host. A signed-in browser crawl does not load a URL your scope excludes or one that logs out.");
                    ui.end_row();
                });
                ui.label(RichText::new("With a username, the crawl first finds the site's login form, submits these credentials, and crawls and audits in that session. Session cookies start the scan in a session you already have. Neither is saved with the project.").size(12.0).color(theme::ink_hint()));
                ui.add_space(6.0);
                ui.label(RichText::new("Crawl and audit follows links, robots.txt and sitemap.xml from each URL on the same origin within the scan configuration's crawl limits, then audits every item found. Crawl does the same crawl and fills the site map without auditing anything. Audit selected items audits only the URLs listed.").size(12.0).color(theme::ink_hint()));
                ui.add_space(8.0);
                // #1027: Burp's Resource pool.
                ui.label(RichText::new("Resource pool").strong().size(14.0));
                crate::pool_ui::new_scan_step(app, ui);
                ui.add_space(8.0);
                crate::scan_library_ui::launch_picker(app, ui);
            }, |ui, app| {
                let api_scan = app.dash.new_scan_type == 3;
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let ok = egui::Button::new(RichText::new("OK").strong().color(egui::Color32::WHITE)).fill(theme::accent_strong()).min_size(egui::vec2(70.0, 24.0));
                    let clicked = ui.add(ok).clicked();
                    let no_url = !api_scan && app.dash.new_scan_urls.trim().is_empty();
                    if clicked && no_url {
                        feedback::toast(feedback::Level::Warn, "Enter at least one URL to scan");
                    } else if clicked {
                        let urls: Vec<String> = app.dash.new_scan_urls.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect();
                        let urls = with_protocols(urls, app.dash.new_scan_both_protocols);
                        let (mut settings, applied) = crate::scan_library_ui::launch_settings(app);
                        let (pool, added) = crate::pool_ui::new_scan_pool(app);
                        settings.pool = pool.clone();
                        settings.config.crawl.exclude = exclude_prefixes(&app.dash.new_scan_exclude);
                        settings.config.crawl.login = new_scan_login(&app.dash);
                        settings.config.crawl.session_cookies = new_scan_cookies(&app.dash);
                        if !applied.is_empty() {
                            app.shared.log(&format!("Scan configuration from library: {}", applied.join(", ")));
                        }
                        if api_scan {
                            if start_api_scan(app, &applied, settings, pool.clone().filter(|_| added)) {
                                app.dash.new_scan_open = false;
                            } else if let Some(name) = pool.filter(|_| added) {
                                // The dialog stays open: a retry adds it again.
                                webprobe_core::resource_pool::remove_pool(&app.shared, &name);
                            }
                        } else {
                            start_url_scan(app, urls, &applied, settings);
                            app.dash.new_scan_open = false;
                            app.dash.task = crate::dash_view::DashCard::Direct;
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        app.dash.new_scan_open = false;
                    }
                });
            });
        if !open {
            app.dash.new_scan_open = false;
        }
    }
    #[cfg(feature = "agent")]
    new_agent_dialog(app, ui);
}

/// F-22 D2: the New agent task dialog. Goal and scope origins (one URL
/// per line; the task scope is advanced-mode with the port named, so a
/// non-default port must appear in its origin). Budgets are the v1
/// defaults; the model is the session's AI connection (the AI tab).
#[cfg(feature = "agent")]
fn new_agent_dialog(app: &mut App, ui: &mut Ui) {
    if !app.dash.new_agent_open {
        return;
    }
    let mut open = true;
    let mut started = false;
    crate::dialog::window("New agent task")
        .default_pos(crate::theme::window_pos(ui.ctx()))
        .default_width(560.0)
        .show_dialog_buttons(
            ui.ctx(),
            &mut open,
            app,
            |ui, app| {
                ui.label(RichText::new("Goal").size(12.5).color(theme::ink()));
                crate::dialog::long_text(
                    ui,
                    "new_agent_goal",
                    &mut app.dash.new_agent_goal,
                    3,
                    10,
                    520.0,
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Scope origins, one URL per line (the port is named)")
                        .size(12.5)
                        .color(theme::ink()),
                );
                crate::dialog::long_text(
                    ui,
                    "new_agent_scope",
                    &mut app.dash.new_agent_scope,
                    3,
                    10,
                    520.0,
                );
                ui.add_space(4.0);
                let cfg = webprobe_core::ext_ai::ext_ai().config();
                let endpoint = if cfg.endpoint.is_empty() {
                    "no AI endpoint configured - the task will fail its first model call"
                        .to_string()
                } else {
                    cfg.endpoint.clone()
                };
                ui.label(
                    RichText::new(format!(
                        "Model: {} at {} - default budgets",
                        cfg.model, endpoint
                    ))
                    .size(12.0)
                    .color(theme::ink_dim()),
                );
            },
            |ui, app| {
                let cfg = webprobe_core::ext_ai::ext_ai().config();
                ui.add_space(8.0);
                let goal = app.dash.new_agent_goal.trim().to_string();
                let origins: Vec<String> = app
                    .dash
                    .new_agent_scope
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_string)
                    .collect();
                if ui
                    .add_enabled(
                        !goal.is_empty() && !origins.is_empty(),
                        egui::Button::new("Start task"),
                    )
                    .clicked()
                {
                    // The base journal path; the engine mints the per-task
                    // <base>-<id>.json from it (#1373 r1).
                    let (journal, project) = if app.proj.path.is_empty() {
                        let dir = std::env::temp_dir()
                            .join(format!("webprobe-agent-{}", std::process::id()));
                        if let Err(e) = crate::util::private_dir(&dir) {
                            app.shared
                                .log(&format!("Agent journal folder {}: {e}", dir.display()));
                        }
                        (dir.join("webprobe.agent.json"), "unsaved".to_string())
                    } else {
                        let p = std::path::Path::new(&app.proj.path);
                        (
                            p.with_extension("agent.json"),
                            p.file_stem()
                                .map(|s| s.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "project".to_string()),
                        )
                    };
                    let spec =
                        webprobe_core::agent::default_spec(goal, origins, cfg.endpoint, cfg.model);
                    let id = webprobe_core::agent::enqueue(
                        &app.shared,
                        "Agent task",
                        spec,
                        journal,
                        project,
                    );
                    app.dash.task = crate::dash_view::DashCard::Task(id);
                    started = true;
                }
                if ui.button("Cancel").clicked() {
                    app.dash.new_agent_open = false;
                }
            },
        );
    if !open || started {
        app.dash.new_agent_open = false;
    }
}

/// The selected card's agent task, if it is one (F-22 D2).
#[cfg(feature = "agent")]
fn agent_task_selected(app: &App) -> Option<crate::tasks::ScanTask> {
    let crate::dash_view::DashCard::Task(id) = app.dash.task else {
        return None;
    };
    app.shared
        .tasks
        .lock()
        .iter()
        .find(|t| t.id == id && matches!(t.kind, crate::tasks::TaskKind::Agent(_)))
        .cloned()
}

/// Feature-off builds never select an agent task.
#[cfg(not(feature = "agent"))]
fn agent_task_selected(_app: &App) -> Option<crate::tasks::ScanTask> {
    None
}

/// New scan > Protocol settings (#1027). With "Scan using HTTP & HTTPS" a
/// URL on its scheme's default port also gets its other-scheme twin (after
/// it, once); a URL with an explicit port, or another scheme, is scanned as
/// given. "Scan using my specified protocols" keeps the list as it is.
pub(crate) fn with_protocols(urls: Vec<String>, both: bool) -> Vec<String> {
    if !both {
        return urls;
    }
    let mut out: Vec<String> = Vec::new();
    let mut add = |u: String| {
        if !out.iter().any(|o| o.eq_ignore_ascii_case(&u)) {
            out.push(u);
        }
    };
    for u in urls {
        let lower = u.to_ascii_lowercase();
        let (scheme, rest) = if lower.starts_with("https://") {
            ("http://", &u["https://".len()..])
        } else if lower.starts_with("http://") {
            ("https://", &u["http://".len()..])
        } else {
            add(u);
            continue;
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        // A port after the host (and after an IPv6 literal's bracket).
        let has_port = authority
            .rsplit_once(']')
            .map_or(authority, |(_, p)| p)
            .contains(':');
        let twin = (!has_port).then(|| format!("{scheme}{rest}"));
        add(u);
        if let Some(t) = twin {
            add(t);
        }
    }
    out
}

/// New scan > Scan scope: the excluded URL prefixes, one per line.
pub(crate) fn exclude_prefixes(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// A Dashboard Summary card. A card header may carry Burp's right-hand
/// link ("View all", "View configuration", #1207); the call returns
/// whether it was clicked.
fn summary_card(
    ui: &mut Ui,
    title: &str,
    glyph: &str,
    link: Option<&str>,
    add: &mut dyn FnMut(&mut Ui),
) -> bool {
    let mut clicked = false;
    egui::Frame::NONE
        .fill(theme::chrome())
        .corner_radius(4.0)
        .inner_margin(egui::Margin::same(14))
        .outer_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(glyph).size(14.0).color(theme::ink_dim()));
                ui.label(RichText::new(title).strong().size(13.0).color(theme::ink()));
                if let Some(link) = link {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        clicked = ui
                            .link(RichText::new(link).size(12.5).underline())
                            .clicked();
                    });
                }
            });
            ui.add_space(6.0);
            add(ui);
        });
    clicked
}

/// Dashboard > Summary: "Most serious vulnerabilities found" plus the Task
/// configuration / progress / log cards.
pub(crate) fn dashboard_summary(app: &mut App, ui: &mut Ui, issues: &[&crate::scan::ScanIssue]) {
    egui_extras::StripBuilder::new(ui)
        .size(egui_extras::Size::relative(0.52))
        .size(egui_extras::Size::remainder())
        .horizontal(|mut strip| {
            strip.cell(|ui| {
                let mut opened = None;
                let view_all = summary_card(ui, "Most serious vulnerabilities found (live)", theme::icon::WARNING, Some("View all"), &mut |ui| {
                    let mut v: Vec<&crate::scan::ScanIssue> = issues.iter().copied().filter(|i| !i.false_positive).collect();
                    let rank = |s: &str| match s { "high" => 0, "medium" => 1, "low" => 2, _ => 3 };
                    v.sort_by_key(|i| (rank(&i.sev), std::cmp::Reverse(i.ts)));
                    egui::Frame::NONE.stroke(egui::Stroke::new(1.0, theme::line())).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.set_min_height((ui.available_height() - 20.0).max(200.0));
                        opened = top_issues(ui, &v, |i| {
                            let mut origins = app.detail.issue_origins.borrow_mut();
                            origins.of(&app.shared, i)
                        });
                        if v.is_empty() {
                            ui.add_space(60.0);
                            ui.vertical_centered(|ui| {
                                ui.label(RichText::new("No issues to show").strong().size(16.0).color(theme::ink()));
                                ui.add_space(8.0);
                                ui.label(RichText::new("Any issues found during the audit will be displayed here.").size(12.5).color(theme::ink_dim()));
                            });
                        }
                    });
                });
                // Burp's "View all" opens the task's Issues sub-tab (#1207),
                // and a row opens it on that issue.
                if view_all || opened.is_some() {
                    app.dash.sub = 2;
                }
                if let Some(id) = opened {
                    app.dash.scan_sel = Some(id);
                    let own = issues.iter().map(|i| i.id).collect();
                    let (_, rows) = super::scanner::issue_rows(app, Some(&own));
                    app.dash.scan_table.reveal_row = rows.iter().position(|i| i.id == id);
                }
            });
            strip.cell(|ui| task_side_cards(app, ui));
        });
}

/// How many issues the Summary lists; "View all" has the rest.
const TOP_ISSUES: usize = 30;

/// The Summary's issue rows, as wide as their card: a long name is cut, not
/// the cards beside it. Returns the issue whose row was clicked.
fn top_issues(
    ui: &mut Ui,
    issues: &[&crate::scan::ScanIssue],
    origin_of: impl Fn(&crate::scan::ScanIssue) -> std::sync::Arc<str>,
) -> Option<u64> {
    const ROW: f32 = 20.0;
    const TIME: f32 = 64.0;
    ui.spacing_mut().item_spacing = egui::vec2(6.0, 0.0);
    let full = ui.available_width();
    let host = (full * 0.34).clamp(90.0, 240.0);
    let name = (full - host - TIME - 30.0).max(80.0);
    let cell = |ui: &mut Ui, width: f32, text: RichText| {
        ui.allocate_ui_with_layout(
            egui::vec2(width, ROW),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_min_width(width);
                ui.add(egui::Label::new(text).truncate().selectable(false));
            },
        );
    };
    ui.horizontal(|ui| {
        ui.add_space(16.0);
        for (title, width) in [("Issue type", name), ("Host", host), ("Time", TIME)] {
            cell(
                ui,
                width,
                RichText::new(title).size(12.5).color(theme::ink()),
            );
        }
    });
    let mut clicked = None;
    for (n, i) in issues.iter().take(TOP_ISSUES).enumerate() {
        let origin = origin_of(i);
        let rect = egui::Rect::from_min_size(ui.cursor().min, egui::vec2(full, ROW));
        let row = ui.interact(
            rect,
            ui.scope_id().with(("dash_top_issue", i.id)),
            egui::Sense::click(),
        );
        if row.hovered() {
            ui.painter().rect_filled(rect, 0.0, theme::row_hover_bg());
        } else if n % 2 == 1 && crate::ui_prefs::striped() {
            ui.painter()
                .rect_filled(rect, 0.0, ui.visuals().faint_bg_color);
        }
        ui.horizontal(|ui| {
            ui.add_space(4.0);
            let dot = RichText::new("\u{25CF}").size(10.0);
            cell(ui, 6.0, dot.color(theme::issue_colour(&i.sev)));
            let time = if i.ts > 0 {
                time_of_day(i.ts)
            } else {
                String::new()
            };
            for (text, width) in [(&*i.name, name), (&*origin, host), (&*time, TIME)] {
                let text = RichText::new(text).size(12.5);
                cell(ui, width, text.color(theme::ink_dim()));
            }
        });
        // The same finding on several pages is told apart by its path.
        let row = row.on_hover_text(format!("{origin}{}\nClick to open this issue", i.path));
        row.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::Role::Button,
                true,
                format!("{} {origin}{}", i.name, i.path),
            )
        });
        if row.clicked() {
            clicked = Some(i.id);
        }
    }
    clicked
}

/// An event line for the Task log: without the code that the diagnostics
/// put first, and with their counts in brackets. The Event log keeps the
/// line as it was written.
fn task_log_line(message: &str) -> String {
    let coded = message.split_once(": ").filter(|(code, _)| {
        code.contains('.')
            && code
                .chars()
                .all(|c| c.is_ascii_lowercase() || matches!(c, '.' | '_'))
    });
    let Some((_, text)) = coded else {
        return message.to_string();
    };
    let words: Vec<&str> = text.split(' ').collect();
    let first = words
        .iter()
        .rposition(|w| !w.contains('='))
        .map_or(0, |at| at + 1);
    if first == words.len() {
        return text.to_string();
    }
    let fields: Vec<String> = words[first..]
        .iter()
        .map(|w| w.replacen('=', " ", 1).replace('_', " "))
        .collect();
    format!("{} ({})", words[..first].join(" "), fields.join(", "))
}

/// The Summary's right-hand cards: Task configuration, Task progress
/// and Task log for the selected task.
fn task_side_cards(app: &mut App, ui: &mut Ui) {
    let cfg = {
        let tasks = app.shared.tasks.lock();
        let selected = match app.dash.task {
            crate::dash_view::DashCard::Task(id) => tasks.iter().find(|t| t.id == id),
            _ => None,
        };
        crate::dash_view::task_configuration(
            app.dash.task,
            selected,
            selected.and_then(|t| t.config_name.as_deref()),
        )
    };
    let view_cfg = summary_card(
        ui,
        "Task configuration",
        theme::icon::GEAR,
        Some("View configuration"),
        &mut |ui| {
            egui::Grid::new("dash_cfg")
                .num_columns(2)
                .spacing([40.0, 8.0])
                .show(ui, |ui| {
                    for (k, v) in [
                        ("Task type:", cfg.task_type),
                        ("Scope:", cfg.scope.as_str()),
                        ("Configuration:", cfg.configuration.as_str()),
                    ] {
                        ui.label(RichText::new(k).strong().size(12.5).color(theme::ink()));
                        ui.label(RichText::new(v).size(12.5).color(theme::ink_dim()));
                        ui.end_row();
                    }
                    if cfg.show_capturing {
                        ui.label(
                            RichText::new("Capturing")
                                .strong()
                                .size(12.5)
                                .color(theme::ink()),
                        );
                        let flag = if app.dash.task == crate::dash_view::DashCard::Crawl {
                            &app.shared.crawl.capture
                        } else {
                            &app.shared.scan_cfg.enabled
                        };
                        let mut on = flag.load(Ordering::SeqCst);
                        if ui.add(crate::history_filter::toggle(&mut on)).changed() {
                            flag.store(on, Ordering::SeqCst);
                        }
                        ui.end_row();
                    }
                });
        },
    );
    // #1428: the selected task's own run (tasks run side by side); other
    // cards read the shared one.
    let run = match app.dash.task {
        crate::dash_view::DashCard::Task(id) => app.shared.scan.task_run(id),
        _ => None,
    }
    .unwrap_or_else(|| app.shared.scan.run());
    let (done, all, busy) = (
        run.done.load(Ordering::SeqCst),
        run.total.load(Ordering::SeqCst),
        app.shared.scan.is_busy(),
    );
    let msgs = app.shared.conn.messages.load(Ordering::SeqCst);
    // The live tasks' numbers are about proxied traffic: a Scanner or
    // crawl request listed in history (#1666) is not one of their items.
    let counts = app.dash.traffic.borrow_mut().now(&app.shared.history);
    let (total, audited, net_errors) = (counts.proxied, counts.audited, counts.no_response);
    // #578: progress belongs to the selected card. A queued
    // scan task carries its own counters; the crawl card
    // counts captured history; the live audit (and the
    // direct scan, card 2) keep the shared scan-engine
    // counters, which are theirs alone either way.
    let queued = match app.dash.task {
        crate::dash_view::DashCard::Task(id) => {
            app.shared.tasks.lock().iter().find(|t| t.id == id).cloned()
        }
        _ => None,
    };
    let (prog_total, prog_completed, prog_pending, prog_in_progress, prog_requests, prog_errors) =
        if let Some(t) = &queued {
            let total = t.total.unwrap_or(t.done);
            // Burp's Requests is the scanner requests the task sent
            // (`Audit.requestCount()`), not its finished items.
            // The task's own failed requests (#661), kept with the project.
            let errors = webprobe_core::tasks::errors_of(&app.shared, t).to_string();
            (
                total,
                t.done,
                total.saturating_sub(t.done),
                usize::from(t.state == crate::tasks::TaskState::Running),
                app.shared.scan.sends_of(t.id),
                errors,
            )
        } else if app.dash.task == crate::dash_view::DashCard::Crawl {
            (
                total,
                audited,
                total.saturating_sub(audited),
                usize::from(busy),
                msgs + done,
                net_errors.to_string(),
            )
        } else if busy {
            (
                all,
                done,
                all.saturating_sub(done),
                1,
                msgs + done,
                net_errors.to_string(),
            )
        } else {
            // What came while task execution was paused is not audited yet.
            let held = webprobe_core::net::live_audit(&app.shared).held_for_audit();
            let done_now = audited.saturating_sub(held);
            (
                audited,
                done_now,
                held,
                0,
                msgs + done,
                net_errors.to_string(),
            )
        };
    if view_cfg {
        // Burp's "View configuration" shows the configuration the
        // task runs with (#1207): the configuration library, where
        // a recorded library configuration is listed by name.
        app.shell.settings_help = crate::ui::SettingsPane::ConfigurationLibrary;
        app.shell.settings_open = true;
    }
    // #1324 C/D: the live crawl has its own counters and log (Burp's
    // Site map items added / Responses processed / Responses queued).
    let crawl = (app.dash.task == crate::dash_view::DashCard::Crawl).then(|| {
        let p = app.shared.crawl.progress.lock();
        (
            p.added,
            p.processed,
            p.log.iter().rev().take(8).cloned().collect::<Vec<_>>(),
            p.queued.len(),
        )
    });
    if let Some((added, processed, _, queued)) = &crawl {
        summary_card(ui, "Task progress", theme::icon::CLOCK, None, &mut |ui| {
            egui::Grid::new("dash_crawl_prog")
                .num_columns(2)
                .spacing([30.0, 8.0])
                .show(ui, |ui| {
                    for (k, v) in [
                        ("Site map items added:", added.to_string()),
                        ("Responses processed:", processed.to_string()),
                        ("Responses queued:", queued.to_string()),
                    ] {
                        ui.label(RichText::new(k).strong().size(12.5).color(theme::ink()));
                        ui.label(RichText::new(v).size(12.5).color(theme::ink_dim()));
                        ui.end_row();
                    }
                });
        });
    } else {
        summary_card(ui, "Task progress", theme::icon::CLOCK, None, &mut |ui| {
            egui::Grid::new("dash_prog")
                .num_columns(4)
                .spacing([30.0, 8.0])
                .show(ui, |ui| {
                    let row = |ui: &mut Ui, a: &str, av: String, b: &str, bv: String| {
                        ui.label(RichText::new(a).strong().size(12.5).color(theme::ink()));
                        ui.label(RichText::new(av).size(12.5).color(theme::ink_dim()));
                        ui.label(RichText::new(b).strong().size(12.5).color(theme::ink()));
                        ui.label(RichText::new(bv).size(12.5).color(theme::ink_dim()));
                        ui.end_row();
                    };
                    row(
                        ui,
                        "Total audit items:",
                        prog_total.to_string(),
                        "Requests:",
                        prog_requests.to_string(),
                    );
                    row(
                        ui,
                        "Audit items pending:",
                        prog_pending.to_string(),
                        "Network errors:",
                        prog_errors.clone(),
                    );
                    row(
                        ui,
                        "Audit items in progress:",
                        prog_in_progress.to_string(),
                        "",
                        String::new(),
                    );
                    row(
                        ui,
                        "Audit items completed:",
                        prog_completed.to_string(),
                        "",
                        String::new(),
                    );
                });
        });
    }
    summary_card(ui, "Task log", theme::icon::CLOCK, None, &mut |ui| {
        if let Some((_, _, lines, _)) = &crawl {
            for line in lines {
                ui.label(RichText::new(line).size(12.0).color(theme::ink_dim()));
            }
            return;
        }
        let events: Vec<String> = app
            .shared
            .events
            .lock()
            .iter()
            .rev()
            .take(8)
            .cloned()
            .collect();
        for ev in events {
            let msg = ev.split_once("] ").map(|x| x.1.to_string()).unwrap_or(ev);
            let msg = task_log_line(&msg);
            ui.label(RichText::new(msg).size(12.0).color(theme::ink_dim()));
        }
    });
}

/// Dashboard > live passive crawl task > Summary (live Burp 2026.7.3,
/// 2026-12-09; #1324): "Items added to site map" beside the Task
/// configuration / progress / log cards. Burp's crawl task has no issues
/// card; its one sub-tab is Summary.
fn crawl_summary(app: &mut App, ui: &mut Ui) {
    egui_extras::StripBuilder::new(ui)
        .size(egui_extras::Size::relative(0.5))
        .size(egui_extras::Size::remainder())
        .horizontal(|mut strip| {
            strip.cell(|ui| {
                // #1329: the panel lists the responses the crawl processed
                // (its own record, so a row captured while Capturing was
                // off never shows), oldest first the way Burp appends. The
                // rows rebuild only when the history or the crawl's record
                // changed: a frame does not walk the history (and hold its
                // lock) for nothing.
                type Cache = ((usize, u64, u64), std::sync::Arc<Vec<net::HistRow>>);
                let cache_id = egui::Id::unique("dash_crawl_items_rows");
                // #1329 r3: the record's stamp is its monotonic counter
                // (its length saturates at the bound).
                let stamp = (
                    app.shared.history.len(),
                    app.shared.history.max_id(),
                    app.shared.crawl.captured_seq.load(Ordering::SeqCst),
                );
                let cached: Option<Cache> = ui.data_mut(|d| d.get_temp(cache_id));
                let items = match cached {
                    Some((at, rows)) if at == stamp => rows,
                    _ => {
                        let captured: std::collections::HashSet<u64> =
                            app.shared.crawl.captured.lock().iter().cloned().collect();
                        // #1329 r3: newest first, filter, stop after 200 - a
                        // full history no longer walks from the front.
                        let history = &app.shared.history;
                        let mut rows =
                            history.newest(Which::All, 200, |e| captured.contains(&e.id));
                        rows.reverse();
                        let rows = std::sync::Arc::new(rows);
                        ui.data_mut(|d| d.insert_temp::<Cache>(cache_id, (stamp, rows.clone())));
                        rows
                    }
                };
                let view_map = summary_card(ui, "Items added to site map", theme::icon::GLOBE, Some("View site map"), &mut |ui| {
                    egui::Frame::NONE.stroke(egui::Stroke::new(1.0, theme::line())).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.set_min_height((ui.available_height() - 20.0).max(200.0));
                        egui::Grid::new("dash_crawl_items").num_columns(5).striped(crate::ui_prefs::striped()).min_col_width(60.0).show(ui, |ui| {
                            for h in ["Host", "Method", "URL", "Status code", "MIME type"] {
                                ui.label(RichText::new(h).size(12.5).color(theme::ink()));
                            }
                            ui.end_row();
                            for e in items.iter() {
                                // Burp's Host cell is the bare host
                                // ("127.0.0.1 GET /rand 200 JSON").
                                ui.label(RichText::new(&e.host).size(12.5).color(theme::ink_dim()));
                                ui.label(RichText::new(&e.method).size(12.5).color(theme::ink_dim()));
                                ui.label(RichText::new(&e.path).size(12.5).color(theme::ink_dim()));
                                ui.label(RichText::new(&e.status).size(12.5).color(theme::ink_dim()));
                                ui.label(RichText::new(crate::history_filter::HistoryFilter::burp_mime_of(e)).size(12.5).color(theme::ink_dim()));
                                ui.end_row();
                            }
                        });
                        if items.is_empty() {
                            ui.add_space(60.0);
                            ui.vertical_centered(|ui| {
                                ui.label(RichText::new("No items to show").strong().size(16.0).color(theme::ink()));
                                ui.add_space(8.0);
                                ui.label(RichText::new("Items found in the crawl will display here.").size(12.5).color(theme::ink_dim()));
                            });
                        }
                    });
                });
                if view_map {
                    // Burp's "View site map" opens Target > Site map.
                    app.tab = Tab::Target;
                    app.target.sub = 0;
                }
            });
            strip.cell(|ui| task_side_cards(app, ui));
        });
}

/// Dashboard > New scan: fetch each URL once and run the active audit on it,
/// one after the other (Burp: "Audit" scan type over the listed URLs).
/// What a task card (a DashCard::Task selection) shows, read from the
/// task list.
#[derive(Debug, PartialEq)]
enum TaskRows {
    /// Not a task card (Crawl, Audit and Direct are the live cards).
    NotATask,
    /// The selected task is no longer in the list: no rows at all.
    Missing,
    /// An Audit or Single task: exactly its own items.
    Ids(std::collections::HashSet<u64>),
    /// A crawl-audit task: rows under its seed URLs.
    Urls(Vec<String>),
}

/// #1324 item E / #1336 item 2: the Dashboard's Audit log, after Burp's
/// documented table: the issue events of the selected task's audit phase,
/// scoped to the card the way its other sub-tabs are. A search box, sortable
/// columns, a column chooser and severity filters; a selected row shows its
/// issue's Advisory / Request / Response below; right-click offers Add
/// comment and the issue's actions (Report, Set severity / confidence, Mark
/// as false positive, Copy URL, Delete).
fn audit_log_tab(app: &mut App, ui: &mut Ui) {
    let names: std::collections::HashMap<u64, String> = app
        .shared
        .tasks
        .lock()
        .iter()
        .map(|t| (t.id, t.name.clone()))
        .collect();
    let sev_word = |s: &str| -> String {
        match s {
            "high" => "High",
            "medium" => "Medium",
            "low" => "Low",
            "info" => "Information",
            other => other,
        }
        .to_string()
    };
    let sev_on = app.dash.audit_sev;
    // Built once per change of the log, the card, the filters or the sort:
    // the log holds up to 10,000 rows, and copying, filtering and sorting
    // them on every frame was a fixed cost per frame.
    let mut named: Vec<(u64, String)> = names.iter().map(|(id, n)| (*id, n.clone())).collect();
    named.sort_unstable();
    let audit_key = crate::dash_view::AuditKey {
        revision: crate::scan::audit_log_revision(&app.shared),
        card: app.dash.task,
        severities: sev_on,
        filter: app.dash.audit_table.filter.clone(),
        sort: (app.dash.audit_table.sort_col, app.dash.audit_table.sort_asc),
        names: named,
    };
    let rows = app.dash.audit_rows.rows_for(audit_key, || {
        // (row, Source, Severity as shown)
        let all: Vec<(crate::scan::AuditLogEntry, String, String)> =
            crate::scan::audit_log_rows(&app.shared)
                .into_iter()
                .filter(|e| match (app.dash.task, e.task) {
                    (crate::dash_view::DashCard::Audit, None) => true,
                    (crate::dash_view::DashCard::Direct, Some(0)) => true,
                    (crate::dash_view::DashCard::Task(card), Some(task)) => card == task,
                    _ => false,
                })
                .rev()
                .map(|e| {
                    let source = match e.task {
                        None => "Live audit".to_string(),
                        Some(0) => "Active scan".to_string(),
                        Some(t) => names
                            .get(&t)
                            .cloned()
                            .unwrap_or_else(|| format!("Task {t}")),
                    };
                    let sev = sev_word(&e.sev);
                    (e, source, sev)
                })
                .collect();
        app.dash.audit_any = !all.is_empty();
        let shown: Vec<_> = all
            .into_iter()
            .filter(|(e, _, _)| {
                let k = match e.sev.as_str() {
                    "high" => 0,
                    "medium" => 1,
                    "low" => 2,
                    _ => 3,
                };
                sev_on[k]
            })
            .collect();
        let mut rows = table::filter_rows(&shown, &app.dash.audit_table, |(e, src, sev)| {
            format!(
                "{} {src} {} {} {} {} {} {sev} {} {}",
                e.n,
                e.action.label(),
                e.issue,
                e.host,
                e.path,
                e.insertion_point,
                e.confidence,
                e.comment
            )
        });
        table::sort_rows(
            &mut rows,
            &app.dash.audit_table,
            |(e, src, sev), col| match col {
                0 | 1 => format!("{:020}", e.n),
                2 => src.clone(),
                3 => e.action.label().to_string(),
                4 => e.issue.clone(),
                5 => e.host.clone(),
                6 => e.path.clone(),
                7 => e.insertion_point.clone(),
                8 => sev.clone(),
                9 => e.confidence.clone(),
                _ => e.comment.clone(),
            },
        );
        rows
    });
    let any = app.dash.audit_any;
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Severity:")
                .size(12.5)
                .color(theme::ink_dim()),
        );
        for (k, label) in ["High", "Medium", "Low", "Information"].iter().enumerate() {
            ui.checkbox(&mut app.dash.audit_sev[k], *label);
        }
    });
    let columns = [
        // Narrow enough that all eleven fit beside the task list; the
        // dividers widen any of them.
        table::Column::new("#", 40.0),
        table::Column::new("Time", 100.0),
        table::Column::new("Source", 100.0),
        table::Column::new("Action", 100.0),
        table::Column::new("Issue type", 150.0),
        table::Column::new("Host", 90.0),
        table::Column::new("Path", 90.0),
        table::Column::new("Insertion point", 80.0),
        table::Column::new("Severity", 80.0),
        table::Column::new("Confidence", 80.0),
        table::Column::new("Comment", 120.0),
    ];
    let issues = app.shared.issues.snapshot();
    let live: std::collections::HashMap<u64, &crate::scan::ScanIssue> =
        issues.iter().map(|i| (i.id, i)).collect();
    let mut selected = app.dash.audit_sel;
    table::keyboard_select(
        ui.ctx(),
        &rows[..],
        &mut selected,
        &mut app.dash.audit_table,
        20,
        |(e, _, _)| e.n,
    );
    let mut comment: Option<(u64, String)> = None;
    let mut action: Option<(u64, crate::issue_view::IssueAction)> = None;
    let table_h = if selected.is_some() {
        (ui.available_height() * 0.45).max(140.0)
    } else {
        ui.available_height() - 10.0
    };
    let row_h = theme::appearance().1.row_height();
    egui::ScrollArea::vertical()
        .id_salt("dash_audit_log")
        .max_height(table_h.max(140.0))
        .show(ui, |ui| {
            let view = app.dash.audit_table.clone();
            table::data_table(
                ui,
                "dash_audit_log",
                &columns,
                &rows,
                &mut app.dash.audit_table,
                row_h,
                |(e, src, sev), ui| {
                    if selected == Some(e.n) {
                        let rr = egui::Rect::from_min_size(
                            ui.cursor().min,
                            egui::vec2(ui.available_width(), row_h),
                        );
                        ui.painter().rect_filled(rr, 0.0, theme::selection_bg());
                    }
                    let row = ui
                        .horizontal(|ui| {
                            let cells = [
                                e.n.to_string(),
                                crate::timefmt::display_time(e.ts),
                                src.clone(),
                                e.action.label().to_string(),
                                e.issue.clone(),
                                e.host.clone(),
                                e.path.clone(),
                                e.insertion_point.clone(),
                                sev.clone(),
                                e.confidence.clone(),
                                e.comment.clone(),
                            ];
                            let dim = Some(theme::ink_dim());
                            let cells: Vec<_> = (cells.into_iter().enumerate())
                                .map(|(k, cell)| (k, cell, dim))
                                .collect();
                            table::cells(ui, &columns, &view, row_h, &cells);
                        })
                        .response
                        .interact(egui::Sense::click());
                    if row.clicked() {
                        selected = Some(e.n);
                    }
                    row.context_menu(|ui| {
                        // Burp: right-click a log entry > Add comment, and
                        // the issue's own actions.
                        let label = if e.comment.is_empty() {
                            "Add comment"
                        } else {
                            "Edit comment"
                        };
                        if ui.button(label).clicked() {
                            comment = Some((e.n, e.comment.clone()));
                            ui.close();
                        }
                        if let Some(issue) = live.get(&e.issue_id) {
                            ui.separator();
                            if let Some(a) = crate::issue_view::issue_menu(ui, issue) {
                                action = Some((e.issue_id, a));
                            }
                            crate::ext_menu::issue_submenu(ui, &app.shared, issue, "Target");
                        }
                        ui.separator();
                        crate::table::copy_menu(ui);
                    });
                },
            );
            if rows.is_empty() {
                hint(
                    ui,
                    if any {
                        "No Audit log items match the filter."
                    } else {
                        "Nothing logged yet."
                    },
                );
            }
        });
    if comment.is_some() {
        app.dash.audit_comment = comment;
    }
    if let Some((id, a)) = action
        && let Some(ids) = super::scanner::run_issue_action(app, ui.ctx(), id, &a)
    {
        app.eng.report.open_for(ids);
    }
    app.dash.audit_sel = selected;
    // The selected row's issue, Burp's Advisory / Request / Response tabs.
    let Some(n) = selected else { return };
    let Some((e, _, sev)) = rows.iter().find(|(e, _, _)| e.n == n) else {
        return;
    };
    ui.add_space(4.0);
    let issue = app
        .shared
        .issues
        .lock()
        .iter()
        .find(|i| e.issue_id != 0 && i.id == e.issue_id)
        .cloned();
    match issue {
        Some(issue) => {
            let colour = super::scanner::scan_sev_color(&issue.sev);
            if crate::issue_view::issue_detail(app, ui, &issue, sev, colour)
                && let Some(it) = app
                    .shared
                    .issues
                    .lock()
                    .iter_mut()
                    .find(|i| i.id == issue.id)
            {
                it.false_positive = !it.false_positive;
            }
        }
        None => hint(ui, "This issue is no longer in the Issues list."),
    }
}

/// #1336 item 4: Burp's "Add comment" on an Audit log item, a small
/// dialog over the Dashboard; OK stores the comment on the row.
fn audit_comment_dialog(app: &mut App, ctx: &egui::Context) {
    let Some((n, mut text)) = app.dash.audit_comment.take() else {
        return;
    };
    let mut open = true;
    let mut done = None;
    let (_, enter) = crate::dialog::window("Add comment")
        .default_pos(crate::theme::window_pos(ctx))
        .resizable(false)
        .show_dialog_enter(ctx, &mut open, |ui| {
            ui.label(
                RichText::new(format!("Comment for Audit log item {n}"))
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
            let edit = ui.add(egui::TextEdit::singleline(&mut text).desired_width(360.0));
            if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                done = Some(true);
            }
            ui.horizontal(|ui| {
                if ui.button("OK").clicked() {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    done = Some(false);
                }
            });
        });
    // Enter with the keyboard outside the field: OK, the default button.
    if enter && open && done.is_none() {
        done = Some(true);
    }
    match done {
        Some(true) => {
            crate::scan::audit_log_set_comment(&app.shared, n, &text);
        }
        Some(false) => {}
        None if open => app.dash.audit_comment = Some((n, text)),
        None => {}
    }
}

/// Burp's "Rename task": OK or Enter keeps the name with the task, and so in
/// the saved project. A blank name is not taken.
fn rename_task_dialog(app: &mut App, ctx: &egui::Context) {
    let Some((id, mut name)) = app.dash.rename.take() else {
        return;
    };
    let mut open = true;
    let mut done = None;
    let (_, enter) = crate::dialog::window("Rename task")
        .resizable(false)
        .default_pos(crate::theme::window_pos(ctx))
        .show_dialog_enter(ctx, &mut open, |ui| {
            let edit = ui.add(egui::TextEdit::singleline(&mut name).desired_width(360.0));
            if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                done = Some(true);
            }
            ui.horizontal(|ui| {
                let named = !name.trim().is_empty();
                if ui.add_enabled(named, egui::Button::new("OK")).clicked() {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    done = Some(false);
                }
            });
        });
    if enter && open && done.is_none() {
        done = Some(true);
    }
    match done {
        Some(true) if !name.trim().is_empty() => {
            webprobe_core::tasks::rename(&app.shared, id, &name);
        }
        Some(false) => {}
        _ if open => app.dash.rename = Some((id, name)),
        _ => {}
    }
}

fn task_rows(tasks: &[crate::tasks::ScanTask], card: crate::dash_view::DashCard) -> TaskRows {
    let crate::dash_view::DashCard::Task(id) = card else {
        return TaskRows::NotATask;
    };
    match tasks.iter().find(|t| t.id == id).map(|t| &t.kind) {
        None => TaskRows::Missing,
        Some(crate::tasks::TaskKind::Audit(items)) => {
            TaskRows::Ids(items.iter().map(|e| e.id).collect())
        }
        Some(crate::tasks::TaskKind::Single { entry, .. }) => {
            TaskRows::Ids([entry.id].into_iter().collect())
        }
        Some(
            crate::tasks::TaskKind::CrawlAudit { urls, .. }
            | crate::tasks::TaskKind::Crawl { urls },
        ) => TaskRows::Urls(urls.clone()),
        // F-22 D1 stub: an agent task's exchanges live in the proxy
        // history, not in scan audit items; the D2 card owns this view.
        // One that still sends its requests has no items to show.
        Some(crate::tasks::TaskKind::Agent(_) | crate::tasks::TaskKind::Send(_)) => {
            TaskRows::Ids(Default::default())
        }
    }
}

/// #1031: the selected Audit item's Base request, Base response and
/// Insertion points, side by side under the table.
fn audit_item_panes(
    ui: &mut egui::Ui,
    e: &net::HistEntry,
    record: Option<webprobe_core::scan::audit_record::AuditRecord>,
) {
    ui.add_space(6.0);
    let request = String::from_utf8_lossy(&e.req_raw).into_owned();
    let response = e
        .resp_raw
        .as_deref()
        .map(|r| String::from_utf8_lossy(r).into_owned())
        .unwrap_or_default();
    let points = audit_points_text(record.as_ref());
    ui.columns(3, |cols| {
        for (ui, (title, text, id)) in cols.iter_mut().zip([
            ("Base request", request, "dash_item_req"),
            ("Base response", response, "dash_item_resp"),
            ("Insertion points", points, "dash_item_points"),
        ]) {
            ui.label(egui::RichText::new(title).strong().size(12.5));
            egui::ScrollArea::both()
                .id_salt(id)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let shown: String = text.chars().take(200_000).collect();
                    ui.label(
                        egui::RichText::new(shown)
                            .monospace()
                            .size(12.0)
                            .color(theme::ink()),
                    );
                });
        }
    });
}

/// The first Audit items column that comes from the item's audit record.
const AUDIT_RECORD_COL: usize = 5;

/// The record's columns, from [`AUDIT_RECORD_COL`] on: the passive, active
/// and JavaScript phases, the insertion points and those scanned, the start
/// and end time. Empty where the audit has nothing to say yet.
fn audit_record_cells(r: &webprobe_core::scan::audit_record::AuditRecord) -> [String; 7] {
    use webprobe_core::scan::audit_record::Phase;
    let phase = |p: Option<Phase>| p.map(|p| p.label()).unwrap_or_default().to_string();
    // The points are known once the active phase has started.
    let audited = matches!(
        r.active,
        Some(Phase::Running | Phase::Done | Phase::Stopped)
    );
    let count = |n: usize| {
        if audited {
            n.to_string()
        } else {
            String::new()
        }
    };
    let time = |t: Option<u64>| t.map(crate::timefmt::display_time).unwrap_or_default();
    [
        phase(r.passive),
        phase(r.active),
        phase(r.javascript),
        count(r.points.len()),
        count(r.scanned),
        time(r.started),
        time(r.ended),
    ]
}

/// The sort key of record column `col`: numbers and times by value.
fn audit_sort_key(r: &webprobe_core::scan::audit_record::AuditRecord, col: usize) -> String {
    match col - AUDIT_RECORD_COL {
        3 => format!("{:010}", r.points.len()),
        4 => format!("{:010}", r.scanned),
        5 => format!("{:020}", r.started.unwrap_or(0)),
        6 => format!("{:020}", r.ended.unwrap_or(0)),
        i => audit_record_cells(r).into_iter().nth(i).unwrap_or_default(),
    }
}

/// The Insertion points pane: one point per line, or why there are none.
fn audit_points_text(record: Option<&webprobe_core::scan::audit_record::AuditRecord>) -> String {
    use webprobe_core::scan::audit_record::Phase;
    match record {
        Some(r) if !r.points.is_empty() => r.points.join("\n"),
        Some(r)
            if matches!(
                r.active,
                Some(Phase::Running | Phase::Done | Phase::Stopped)
            ) =>
        {
            "None: only the per-request and per-host checks ran.".to_string()
        }
        Some(r) if r.active == Some(Phase::Queued) => "Not audited yet.".to_string(),
        _ => "No active audit recorded for this item.".to_string(),
    }
}

/// Whether history row `e` belongs on card `card`. A removed task (its card
/// still selected) has no rows: it must not fall back to the live audit set.
fn card_row_matches(
    card: crate::dash_view::DashCard,
    rows: &TaskRows,
    e: &webprobe_core::history::Row,
) -> bool {
    // #1666: a task's items are proxied rows; the requests a scan sent,
    // when they are listed in history too, are not items of any card.
    if !e.source.is_proxy() {
        return false;
    }
    match (card, rows) {
        (crate::dash_view::DashCard::Crawl, _) => true,
        (crate::dash_view::DashCard::Audit | crate::dash_view::DashCard::Direct, _) => e.audited,
        (_, TaskRows::Missing) => false,
        (_, TaskRows::Ids(ids)) => ids.contains(&e.id),
        (_, TaskRows::Urls(urls)) if !urls.is_empty() => {
            let key = format!("{}{}", history_host(e), e.path());
            urls.iter().any(|u| seed_matches(&key, u))
        }
        _ => e.audited,
    }
}

/// Whether `key` (a history row's `scheme://host[:port]` plus path) lies
/// under the crawl seed `seed`: equal, or the next character starts a new
/// path part (`/`), the query (`?`) or the fragment (`#`). A bare prefix
/// would let the seed `https://host/app` also match `/apple`, and
/// `https://host` match `https://hostile`. A trailing slash on the seed is
/// ignored.
fn seed_matches(key: &str, seed: &str) -> bool {
    key.strip_prefix(seed.trim_end_matches('/'))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?', '#']))
}

/// R-16, Burp's API-only scan: each operation of the definition becomes a
/// request; the definition is read off the UI thread and queued as one task,
/// which sends them and audits what came back (#2006). False (with a toast)
/// when the file is not there; one that cannot be read is said later, and the
/// pool `added` for this scan goes again.
pub(crate) fn start_api_scan(
    app: &mut App,
    config: &[String],
    settings: webprobe_core::tasks::TaskScanSettings,
    added: Option<String>,
) -> bool {
    use crate::feedback::{Level, toast};
    let path = app.dash.new_scan_api_path.trim().to_string();
    let base = app.dash.new_scan_api_base.trim().to_string();
    if let Err(e) = std::fs::metadata(&path) {
        toast(Level::Error, format!("Could not read {path}: {e}"));
        return false;
    }
    let workspace = app.dash.api.ws.clone();
    let label = if config.is_empty() {
        "Current scan settings".to_string()
    } else {
        config.join(", ")
    };
    let shared = app.shared.clone();
    let file = std::path::Path::new(&path)
        .file_name()
        .map_or_else(|| path.clone(), |n| n.to_string_lossy().into_owned());
    webprobe_core::util::spawn_contained("api-scan", move || {
        let read = std::fs::read_to_string(&path)
            .map_err(|e| format!("Could not read {path}: {e}"))
            .and_then(|text| {
                let base = (!base.is_empty()).then_some(base.as_str());
                webprobe_core::api_workbench::load_definition(&text, base, &workspace)
                    .map_err(|e| format!("{path}: {e}"))
            });
        let (ops, ws) = match read {
            Ok(definition) => definition,
            Err(e) => {
                if let Some(name) = added {
                    webprobe_core::resource_pool::remove_pool(&shared, &name);
                }
                toast(Level::Error, format!("The API scan did not start. {e}"));
                return;
            }
        };
        let count = webprobe_core::api_workbench::enabled(&ops, &ws).count();
        let name = format!("API scan of {file}");
        // The task is kept in `shared`.
        let session = std::sync::Arc::downgrade(&shared);
        let send = move |go_on: &dyn Fn() -> bool| {
            let shared = session.upgrade();
            shared.map_or_else(Vec::new, |s| send_operations(&s, &file, &ops, &ws, go_on))
        };
        let kind = crate::tasks::TaskKind::Send(crate::tasks::SendFirst {
            count,
            send: std::sync::Arc::new(send),
        });
        let id = crate::tasks::enqueue_with(&shared, name.clone(), kind, settings);
        crate::tasks::set_config_name(&shared, id, Some(label));
        toast(
            Level::Success,
            webprobe_core::util::plurals(format!("{name}: {count} operation(s) queued")),
        );
    });
    true
}

/// Send the operations of the definition `file` as long as `go_on` says so,
/// and say what their tests came to.
fn send_operations(
    shared: &std::sync::Arc<net::Shared>,
    file: &str,
    ops: &[webprobe_core::api_workbench::Operation],
    ws: &webprobe_core::api_workbench::ApiWorkspace,
    go_on: &dyn Fn() -> bool,
) -> Vec<net::HistEntry> {
    use crate::feedback::{Level, toast};
    use webprobe_core::api_workbench::{run_operations, session};
    let mut log = |line: String| shared.log(&format!("API scan of {file}: {line}"));
    let run = run_operations(shared, ops, ws, go_on, &mut log);
    if !run.tests.is_empty() {
        let failed = run.failed();
        toast(
            if failed > 0 { Level::Warn } else { Level::Info },
            format!(
                "API scan of {file}: tests {} passed, {failed} failed (details in the event log)",
                run.passed()
            ),
        );
    }
    session::install(shared, ops, ws, &run, &mut log);
    run.entries
}

/// `config` is the library configurations applied for this scan (empty: the
/// default scan configuration); `settings` are what it runs with (#875).
pub(crate) fn start_url_scan(
    app: &mut App,
    urls: Vec<String>,
    config: &[String],
    settings: webprobe_core::tasks::TaskScanSettings,
) {
    let audit_only = app.dash.new_scan_type == 1;
    let crawl_only = app.dash.new_scan_type == 2;
    let name = format!(
        "{} of {}",
        if audit_only {
            "Audit"
        } else if crawl_only {
            "Crawl"
        } else {
            "Crawl and audit"
        },
        urls.first().cloned().unwrap_or_default()
    );
    let kind = if crawl_only {
        crate::tasks::TaskKind::Crawl { urls }
    } else {
        crate::tasks::TaskKind::CrawlAudit { urls, audit_only }
    };
    let id = crate::tasks::enqueue_with(&app.shared, name, kind, settings);
    let label = if config.is_empty() {
        "Current scan settings".to_string()
    } else {
        config.join(", ")
    };
    crate::tasks::set_config_name(&app.shared, id, Some(label));
}

/// Target > Authorization, and what it asks of the rest of the app.
pub(crate) fn authz_tab(app: &mut App, ui: &mut Ui) {
    use crate::authz_view::{Command, show};
    let issue_menu = |ui: &mut Ui| crate::manual_issue_ui::record_menu(ui, true, true);
    match show(&mut app.target.authz, &app.shared, &issue_menu, ui) {
        Some(Command::Repeater(entry)) => send_entry_to_repeater(app, &entry),
        Some(Command::Issue {
            pick,
            entry,
            messages,
        }) => {
            let refs: Vec<(&[u8], Option<&[u8]>)> = messages
                .iter()
                .map(|(q, s)| (q.as_slice(), s.as_deref()))
                .collect();
            crate::manual_issue_ui::open_for_entries(app, pick, &entry, &refs);
        }
        None => {}
    }
}

/// Proxy history rows sent to the authorization matrix.
pub(crate) fn authz_run_items(app: &mut App, entries: Vec<net::HistEntry>) {
    app.tab = Tab::Target;
    app.target.test_access(&app.shared, entries);
}

pub(crate) fn target(app: &mut App, ui: &mut Ui) {
    // Burp's Target: Site map | Scope | Issues (live 52685 reference).
    // "Authorization" is WebProbe's: what Autorize adds to Burp.
    let labels = ["Site map", "Scope", "Issues", "Authorization"];
    if let Some(v) = sub_tabs(ui, &labels, app.target.sub) {
        app.target.sub = v;
    }
    ui.add_space(6.0);
    match app.target.sub {
        1 => {
            egui::ScrollArea::vertical()
                .id_salt("scope_page")
                .show(ui, |ui| crate::tools::scope_editor(app, ui));
            return;
        }
        2 => {
            // #955: Burp's Target > Issues is the issue definitions
            // reference; the scanner panel is "All issues" (status bar).
            crate::issue_view::issue_definitions(app, ui);
            return;
        }
        crate::authz_view::SUB_TAB => {
            authz_tab(app, ui);
            return;
        }
        _ => {}
    }
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for (i, label) in ["URL view", "Crawl paths view"].iter().enumerate() {
            let sel = app.target.view == i;
            let b = egui::Button::new(RichText::new(*label).size(12.0).color(if sel {
                egui::Color32::WHITE
            } else {
                theme::ink()
            }))
            .fill(if sel { c(0x26649D) } else { theme::header_bg() })
            .corner_radius(2.0);
            if ui.add(b).clicked() {
                app.target.view = i;
            }
        }
    });
    ui.add_space(4.0);
    // Burp's site map filter: text, in-scope only, unrequested items.
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(theme::icon::FUNNEL)
                .size(13.0)
                .color(theme::ink_dim()),
        );
        ui.add(
            egui::TextEdit::singleline(&mut app.target.site_filter.text)
                .hint_text("Filter by host or path")
                .desired_width(220.0),
        );
        ui.checkbox(
            &mut app.target.site_filter.in_scope_only,
            "Show only in-scope items",
        );
        ui.checkbox(
            &mut app.target.site_filter.hide_unrequested,
            "Hide unrequested items",
        );
        // The same strip as HTTP history's (#1705), with what is hidden
        // spelled out; it opens the settings below it.
        let label = format!(
            "\u{25BD}  Filter settings: {}",
            site_filter_summary(&app.target.site_filter.rules)
        );
        let strip = crate::history_filter::filter_strip(
            ui,
            ui.available_width(),
            &label,
            "Change what the site map shows",
        );
        egui::Popup::menu(&strip)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| {
                let r = &mut app.target.site_filter.rules;
                ui.horizontal_top(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Filter by request type").strong());
                        ui.checkbox(
                            &mut r.only_parameterized,
                            "Show only parameterized requests",
                        );
                        ui.checkbox(&mut r.hide_not_found, "Hide not-found items");
                        ui.add_space(8.0);
                        ui.label(RichText::new("Filter by status code").strong());
                        for (i, l) in [
                            "2xx [success]",
                            "3xx [redirection]",
                            "4xx [request error]",
                            "5xx [server error]",
                        ]
                        .iter()
                        .enumerate()
                        {
                            ui.checkbox(&mut r.show_status[i], *l);
                        }
                    });
                    ui.add_space(16.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Filter by MIME type").strong());
                        ui.checkbox(&mut r.show_html, "HTML");
                        ui.checkbox(&mut r.show_script, "Script");
                        ui.checkbox(&mut r.show_xml, "XML");
                        ui.checkbox(&mut r.show_css, "CSS");
                        ui.checkbox(&mut r.show_other_text, "Other text");
                        ui.checkbox(&mut r.show_images, "Images");
                        ui.checkbox(&mut r.show_flash, "Flash");
                        ui.checkbox(&mut r.show_other_binary, "Other binary");
                    });
                    ui.add_space(16.0);
                    crate::history_filter::method_ticks(ui, &mut r.by_method);
                    ui.add_space(16.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Filter by file extension").strong());
                        ui.checkbox(&mut r.show_specific, "Show only:");
                        ui.add(egui::TextEdit::singleline(&mut r.show_items).desired_width(180.0));
                        ui.checkbox(&mut r.hide_specific, "Hide:");
                        ui.add(egui::TextEdit::singleline(&mut r.hide_items).desired_width(180.0));
                        ui.add_space(8.0);
                        message_search_form(ui, &mut r.search);
                        ui.add_space(8.0);
                        ui.label(RichText::new("Filter by annotation").strong());
                        ui.checkbox(&mut r.only_commented, "Show only commented items");
                        ui.checkbox(&mut r.only_highlighted, "Show only highlighted items");
                        ui.add_space(8.0);
                        ui.label(RichText::new("Folders").strong());
                        ui.checkbox(&mut r.hide_empty_folders, "Hide empty folders");
                        ui.add_space(8.0);
                        if ui.button("Show all").clicked() {
                            *r = webprobe_core::project::SiteFilterRules::show_all();
                        }
                        if ui.button("Restore defaults").clicked() {
                            *r = Default::default();
                        }
                    });
                });
            });
    });
    // The filter's script mode: a saved site map Bambda (`node`, a
    // `SiteMapNode`), applied to the proxy and crawl items.
    app.bambdas.ensure_loaded();
    {
        let shared = app.shared.clone();
        let stamp = webprobe_core::bambda_rows::Stamp {
            rows: app.shared.history.len()
                + app.shared.crawl.items.len()
                + app.shared.issues.lock().len(),
            last_id: app.shared.history.max_id(),
        };
        let crate::bambda_ui::State {
            scripts, tables, ..
        } = &mut app.bambdas;
        crate::bambda_tables::bar(
            ui,
            crate::bambda_tables::Table::SiteMap,
            &mut tables.site_map,
            scripts,
            stamp,
            || {
                webprobe_core::bambda_rows::site_map_snapshot(
                    &shared.history,
                    &shared.crawl.items,
                    shared.issues.snapshot(),
                    webprobe_core::bambda::MAX_TABLE_ROWS,
                )
            },
        );
    }
    ui.add_space(4.0);

    let loading = refresh_site_contents(app, ui.ctx());
    // Advanced mode narrows even with no enabled include rule (#853).
    let scope_set = app.shared.scope.lock().narrows();
    let contents = app.target.site_cache.rows().clone();
    let links = &contents.links;
    if loading && contents.len() == 0 {
        ui.add_space(ui.available_height() * 0.25);
        ui.vertical_centered(|ui| {
            ui.label(
                RichText::new("Loading the site map...")
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
        });
        return;
    }
    if contents.len() == 0 && links.is_empty() {
        ui.add_space(ui.available_height() * 0.25);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new(theme::icon::TREE_STRUCTURE).size(56.0).color(c(0x26649D)));
            ui.add_space(8.0);
            ui.label(RichText::new("Site map URL view is empty").strong().size(18.0).color(theme::ink()));
            ui.add_space(8.0);
            ui.label(RichText::new("The site map displays information about the contents of your target applications, along with any issues that have been discovered. The URL view shows your targets as a tree of URLs, organized hierarchically by domain and directory. To populate the URL view, run a scan or browse using WebProbe's browser.").size(12.5).color(theme::ink_dim()));
            ui.add_space(12.0);
            for reason in crate::site_map::why_empty(&app.shared) {
                ui.label(RichText::new(reason).size(12.5).strong().color(theme::ink()));
                ui.add_space(6.0);
            }
            ui.horizontal(|ui| {
                ui.add_space(ui.available_width() / 2.0 - 110.0);
                if ui.button("Learn more").clicked() {
                    app.tab = Tab::Discover;
                }
                let open = egui::Button::new(RichText::new("Open browser").strong().color(egui::Color32::WHITE)).fill(theme::accent_strong());
                if ui.add(open).clicked() {
                    crate::browser_launch_task::launch_preconfigured_browser(&app.shared);
                }
            });
        });
        return;
    }

    // Tree | contents divider: draggable, kept in the project layout.
    let map_w = ui.available_width().max(500.0);
    let tree_w = (map_w * app.target.map_split).clamp(180.0, map_w - 300.0);
    let map_top = ui.cursor().min;
    let map_h = ui.available_height();
    egui_extras::StripBuilder::new(ui)
        .size(egui_extras::Size::exact(tree_w))
        .size(egui_extras::Size::remainder())
        .horizontal(|mut strip| {
            strip.cell(|ui| {
                let r = ui.max_rect();
                ui.painter().vline(
                    r.right(),
                    r.y_range(),
                    egui::Stroke::new(1.0, theme::line()),
                );
                egui::ScrollArea::both()
                    .id_salt("site_tree")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // Swing-tree density: ~18 px rows.
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.spacing_mut().interact_size.y = 18.0;
                        if app.target.view == 1 {
                            ui.label(
                                RichText::new(
                                    "Crawl paths (links found by the live passive crawl)",
                                )
                                .size(12.0)
                                .color(theme::ink_hint()),
                            );
                            for (origin, path) in links.iter() {
                                let label = format!("{origin}{path}");
                                let sel = app.target.node.as_ref()
                                    == Some(&(origin.clone(), path.clone()));
                                if ui
                                    .selectable_label(
                                        sel,
                                        RichText::new(label).size(12.5).color(theme::ink_faint()),
                                    )
                                    .clicked()
                                {
                                    let node = Some((origin.clone(), path.clone()));
                                    app.target.links.node_picked(&app.target.node, &node);
                                    app.target.node = node;
                                }
                            }
                            return;
                        }
                        // "Expand branch" from the node menu, asked for last frame.
                        crate::engagement::open_expanded_folders(ui.ctx());
                        let mut picked = app.target.node.clone();
                        let ids = crate::engagement::folder_id;
                        for (origin, node) in &contents.tree {
                            draw_site_node(
                                ui,
                                app,
                                &mut picked,
                                ids,
                                scope_set,
                                origin,
                                "/",
                                "",
                                node,
                                0,
                            );
                        }
                        app.target.links.node_picked(&app.target.node, &picked);
                        app.target.node = picked;
                    });
            });
            strip.cell(|ui| {
                // The selected node's items in table order. New items are put
                // at their places; another node, order or site map makes the
                // rows anew, on a worker thread when there are many.
                let (origin, prefix) = app.target.node.clone().unwrap_or_default();
                let shown = crate::site_rows::Shown {
                    origin,
                    prefix,
                    sort_col: app.target.table.sort_col,
                    sort_asc: app.target.table.sort_asc,
                };
                update_site_rows(
                    ui.ctx(),
                    &app.shared,
                    (&mut app.target.site_rows, &mut app.target.site_rows_build),
                    &mut app.target.site_multi,
                    "site-rows",
                    shown.clone(),
                    &contents,
                );
                let rows = app.target.site_rows.clone();
                let items = Items::of(&app.shared);
                let current = rows.unread(&shown, &contents) == Some(0);
                let (entry, node) = (&mut app.target.entry, &app.target.node);
                (app.target.links).follow(&contents, node, &rows, current, &items, entry);
                let tabs = app.target.site_tabs;
                if tabs && let Some(tab) = sub_tabs(ui, &SITE_TABS, app.target.site_tab) {
                    app.target.site_tab = tab;
                }
                let (show_table, show_messages) = site_view_parts(tabs, app.target.site_tab);
                let full_h = ui.available_height();
                let (table_size, message_size) = site_part_sizes(show_table, show_messages);
                egui_extras::StripBuilder::new(ui)
                    .size(table_size)
                    .size(message_size)
                    .vertical(|mut col| {
                        col.cell(|ui| {
                            if !show_table {
                                return;
                            }
                            let mut st = app.target.table.clone();
                            if table::keyboard_select(
                                ui.ctx(),
                                &rows.rows,
                                &mut app.target.entry,
                                &mut st,
                                20,
                                |r| r.key,
                            ) && let Some(entry) = app.target.entry
                            {
                                app.target.links.leave();
                                let shift = ui.input(|i| i.modifiers.shift);
                                app.target.site_multi.click(
                                    &rows.keys,
                                    site_key(entry),
                                    false,
                                    shift,
                                );
                            }
                            let multi = std::mem::take(&mut app.target.site_multi);
                            let mut tab_view = app.target.site_tabs;
                            let team = crate::team_ui::row_map(app);
                            let job_free = app.eng.job.is_none();
                            let found = (app.target.links).height(rows.rows.len(), ui);
                            let size = ui.available_size() - egui::vec2(0.0, found);
                            let table = |ui: &mut Ui| {
                                site_contents_table(
                                    ui,
                                    "site_contents",
                                    &app.shared,
                                    &items,
                                    &rows.rows,
                                    &rows.keys,
                                    &mut st,
                                    app.target
                                        .entry
                                        .filter(|_| app.target.links.shown().is_none()),
                                    &multi,
                                    &team,
                                    job_free,
                                    &mut tab_view,
                                )
                            };
                            let clicks = if rows.rows.is_empty() && found > 0.0 {
                                TableClicks::default()
                            } else {
                                ui.allocate_ui(size, table).inner
                            };
                            if found > 0.0
                                && let Some((e, cmd)) =
                                    app.target.links.show(ui, "site_links", &contents)
                            {
                                site_rows_command(app, &[e], cmd);
                            }
                            app.target.table = st;
                            app.target.site_multi = multi;
                            app.target.site_tabs = tab_view;
                            if clicks.pick.is_some() {
                                app.target.entry = clicks.pick;
                                app.target.links.leave();
                            }
                            if let Some((key, ctrl, shift)) = clicks.click {
                                app.target.site_multi.click(&rows.keys, key, ctrl, shift);
                            }
                            if let Some((key, pick)) = clicks.menu {
                                let keys = app.target.site_multi.targets(&rows.keys, key);
                                run_site_menu(app, ui.ctx(), &rows.rows, &keys, key, pick);
                            }
                            // Extension hotkeys of the site-map contents
                            // table: on the selected row, while no text
                            // field has the keyboard.
                            if let Some(key) = app.target.entry
                                && !ui.ctx().egui_wants_keyboard_input()
                            {
                                crate::ext_menu::hotkeys(
                                    ui,
                                    &app.shared,
                                    "SITE_MAP_CONTENTS_TABLE",
                                    None,
                                    || {
                                        let entry = contents.find(&app.shared, key)?;
                                        Some(webprobe_core::ext_host::MenuContext {
                                            tool: "Target".into(),
                                            invocation: "SITE_MAP_TABLE".into(),
                                            messages: vec![crate::ext_menu::message_of(
                                                &app.shared,
                                                &entry,
                                                key.0,
                                            )],
                                            editor: None,
                                            ..Default::default()
                                        })
                                    },
                                );
                            }
                        });
                        col.cell(|ui| {
                            if !show_messages {
                                return;
                            }
                            let e = app.target.entry;
                            let found = app.target.links.shown();
                            let only_found = found.is_some();
                            let e = found.or_else(|| contents.find_shown(&app.shared, e?));
                            // #2099: how a crawled page looked and was found.
                            app.target.page.follow(&app.shared, e.as_deref());
                            if app.target.page.tabs(ui) {
                                app.target.page.show(ui, &app.shared);
                                return;
                            }
                            let e = e.filter(|e| crate::detail_view::at_hand(&app.shared, e));
                            let (req, resp) = site_messages(e.as_deref());
                            let menu = e.as_deref().map(|e| {
                                let crawled = app.target.entry.is_some_and(|key| key.0);
                                let menu = ViewMenu::new(app, "Target", || e.clone());
                                if only_found {
                                    menu
                                } else {
                                    menu.row_of(crawled)
                                }
                            });
                            // #1693: stored bodies are known by their place in
                            // the store; the panes need not fingerprint them.
                            app.target.site_req_pane.stable =
                                e.as_ref().and_then(|e| e.req_raw.stored_identity());
                            app.target.site_resp_pane.stable =
                                resp.as_ref().and_then(|b| b.stored_identity());
                            app.target
                                .site_resp_pane
                                .for_page(|| e.as_deref().map(page_source));
                            let h = ui.available_height().max(full_h * 0.5);
                            // #956: Burp's Inspector sits beside Request and
                            // Response; the dock on the right collapses it,
                            // and a narrow area gives it up so the panes stay usable.
                            let insp_w = site_inspector_width(
                                ui.available_width(),
                                app.target.site_insp_open,
                            );
                            egui_extras::StripBuilder::new(ui)
                                .size(egui_extras::Size::remainder())
                                .size(egui_extras::Size::remainder())
                                .size(egui_extras::Size::exact(insp_w))
                                .size(egui_extras::Size::exact(26.0))
                                .horizontal(|mut s2| {
                                    s2.cell(|ui| {
                                        crate::view_menu::pane(
                                            menu.as_ref(),
                                            ui,
                                            "site_req",
                                            req.as_deref(),
                                            &mut app.target.site_req_pane,
                                            false,
                                            h,
                                            resp.is_some(),
                                        )
                                    });
                                    s2.cell(|ui| {
                                        let r = ui.max_rect();
                                        ui.painter().vline(
                                            r.left(),
                                            r.y_range(),
                                            egui::Stroke::new(1.0, theme::line()),
                                        );
                                        crate::view_menu::pane(
                                            menu.as_ref(),
                                            ui,
                                            "site_resp",
                                            resp.as_deref(),
                                            &mut app.target.site_resp_pane,
                                            true,
                                            h,
                                            resp.is_some(),
                                        )
                                    });
                                    s2.cell(|ui| {
                                        if !app.target.site_insp_open {
                                            return;
                                        }
                                        let r = ui.max_rect();
                                        ui.painter().rect_filled(r, 0.0, theme::chrome());
                                        ui.painter().vline(
                                            r.left(),
                                            r.y_range(),
                                            egui::Stroke::new(1.0, theme::line()),
                                        );
                                        app.target.site_insp.tls = (e.as_ref().filter(|e| e.https))
                                            .and_then(|e| {
                                                crate::net::tls_seen::last(
                                                    &app.shared,
                                                    &e.host,
                                                    e.port,
                                                )
                                            });
                                        crate::msgpane::inspector(
                                            ui,
                                            "site_insp",
                                            req.as_deref(),
                                            resp.as_deref(),
                                            &mut app.target.site_insp,
                                        );
                                    });
                                    s2.cell(|ui| {
                                        let r = ui.max_rect();
                                        ui.painter().rect_filled(r, 0.0, theme::chrome());
                                        ui.painter().vline(
                                            r.left(),
                                            r.y_range(),
                                            egui::Stroke::new(1.0, theme::line()),
                                        );
                                        let active = if app.target.site_insp_open { 0 } else { 1 };
                                        if crate::msgpane::side_dock_of(ui, &["Inspector"], active)
                                            .is_some()
                                        {
                                            app.target.site_insp_open = !app.target.site_insp_open;
                                        }
                                    });
                                });
                            if let Some(menu) = menu {
                                menu.finish(app, ui.ctx());
                            }
                        });
                    });
            });
        });
    crate::widgets::vsplit_handle(
        ui,
        "map_split",
        map_top.x + tree_w,
        map_top.y..=map_top.y + map_h,
        &mut app.target.map_split,
        map_w,
    );
}

/// Bring the cached site map contents up to date with the traffic, the scope
/// and the filter; true while a long history's are being made on a worker.
/// Every window that shows the site map calls it, and they all read the one
/// cache it keeps.
pub(crate) fn refresh_site_contents(app: &mut App, ctx: &egui::Context) -> bool {
    // The site contents are rebuilt only when a row already in them, the
    // scope or the filter changed (a note is an edit, #952 review); what was
    // recorded since the last frame is added to them.
    let edits = (
        app.shared.history.shown_edits(),
        app.shared.crawl.items.shown_edits(),
    );
    let scope_key = app.shared.scope.lock().cache_key();
    let key = crate::target_view::SiteKey {
        edits,
        bambda: app.bambdas.tables.site_map.filter_version(),
        filter: app.target.site_filter.clone(),
        scope: scope_key.clone(),
    };
    // Issue markers: the most severe issue under each node gets a dot.
    // Rebuilt when the issue list changes, not on every frame.
    let issues_rev = app.shared.issues.rev();
    if app.target.issue_marks.0 != issues_rev {
        let marks = app
            .shared
            .issues
            .lock()
            .iter()
            .filter(|i| !i.false_positive)
            .map(|i| crate::site_map::IssueMark {
                host: i.host.clone(),
                path: i.path.clone(),
                rank: crate::report::severity_index(&i.sev),
                place: crate::site_map::Place::of(i),
            })
            .collect();
        app.target.issue_marks = (issues_rev, std::sync::Arc::new(marks));
    }
    // Advanced mode narrows even with no enabled include rule (the scope
    // then holds nothing, #853); simple mode narrows only with includes.
    let scope_set = app.shared.scope.lock().narrows();
    let marks_key = format!("{issues_rev}|{scope_set}|{scope_key}");
    let bambda = app.bambdas.tables.site_map.filter.applied().cloned();
    let follow = {
        let (shared, filter) = (app.shared.clone(), app.target.site_filter.clone());
        let marks = app.target.issue_marks.1.clone();
        move |contents: &mut crate::site_map::SiteContents, stop: &crate::background_view::Stop| {
            let keeps = |row| !stop.is_set() && bambda.as_ref().is_none_or(|a| a.keeps(row));
            contents.follow_until(&shared, &filter, &keeps, stop);
            contents.mark(&marks, &marks_key, &|origin| {
                !scope_set || net::in_scope(&shared, origin)
            });
        }
    };
    let unread = app.target.site_cache.unread(&app.shared);
    let searches = app.target.site_filter.rules.search.is_on();
    // A few new items are searched as they come, whatever their size: made
    // anew for each, a long history would never be ready.
    let many_to_search = searches
        && unread.is_some_and(|n| n > 50)
        && app.target.site_cache.is_long_to_search(&app.shared);
    if !app.target.site_cache.is_current(&key)
        || many_to_search
        || unread.is_none_or(|n| n > crate::background_view::FRAME_ROWS)
    {
        // Made anew. For a long history on a worker thread, and the site
        // map on screen stays until the new one is there.
        let version = app.target.site_cache.version;
        let make = move |stop: &crate::background_view::Stop| {
            let mut contents = crate::site_map::SiteContents::in_place_of(version);
            follow(&mut contents, stop);
            contents
        };
        let (history, items) = (&app.shared.history, &app.shared.crawl.items);
        let build_key = format!(
            "{key:?}|{}|{}",
            history.responses_rev(),
            items.responses_rev()
        );
        let all = Default::default();
        let long = searches
            && (app.target.site_build.is_running()
                || crate::message_search::is_long(history, &all)
                || crate::message_search::is_long(items, &all));
        let rows = (history.len() + items.len()).max(if long {
            crate::background_view::FRAME_ROWS + 1
        } else {
            0
        });
        let built = (app.target.site_build).get(ctx, "site-map", &build_key, rows, make);
        let loading = built.is_none();
        if let Some(contents) = built {
            let old = app.target.site_cache.put(&key, contents);
            let n = old.len();
            crate::background_view::free(old, n);
        }
        loading
    } else {
        // Shared only while the selected node's rows are made from it: what
        // was recorded meanwhile waits for that.
        match app.target.site_cache.exclusive() {
            Some(contents) => follow(contents, &Default::default()),
            None => ctx.request_repaint(),
        }
        false
    }
}

/// One node of the site map tree and, when open, the nodes under it. A click
/// sets `picked`; `ids` keys the open folders, each tree its own.
#[expect(
    clippy::too_many_arguments,
    reason = "the parameters are one call's inputs; a struct would only move the list to the call sites"
)]
fn draw_site_node(
    ui: &mut Ui,
    app: &mut App,
    picked: &mut Option<(String, String)>,
    ids: fn(&str, &str) -> egui::Id,
    scope_set: bool,
    origin: &str,
    prefix: &str,
    name: &str,
    node: &crate::site_map::MapNode,
    depth: usize,
) {
    let full = format!("{prefix}{name}");
    let sel = picked
        .as_ref()
        .map(|(o, p)| o == origin && p == &full)
        .unwrap_or(false);
    // Burp: unrequested items grey; with a scope defined,
    // hosts outside it grey and in-scope hosts in bold.
    let in_scope = depth > 0 || node.in_scope;
    let colour = if node.requested && in_scope {
        theme::ink()
    } else {
        theme::ink_hint()
    };
    let icon = if node.children.is_empty() {
        theme::icon::FILE
    } else {
        theme::icon::FOLDER
    };
    let mut text = RichText::new(format!("{icon} {}", if depth == 0 { origin } else { name }))
        .size(12.5)
        .color(colour);
    if depth == 0 && scope_set && in_scope {
        text = text.strong();
    }
    let dot = |ui: &mut Ui| {
        if let Some(rank) = node.worst {
            let rank = usize::from(rank).min(3);
            let sev = ["high", "medium", "low", "info"][rank];
            ui.label(
                RichText::new("\u{25cf}")
                    .size(10.0)
                    .color(scan_sev_color(sev)),
            )
            .on_hover_text(webprobe_core::util::plurals(format!(
                "{} issue(s) here",
                crate::report::SEVERITIES[rank]
            )));
        }
    };
    if node.children.is_empty() {
        ui.horizontal(|ui| {
            ui.add_space(18.0);
            let r = ui.selectable_label(sel, text);
            dot(ui);
            if r.clicked() {
                *picked = Some((origin.to_string(), full.clone()));
            }
            // L-02: copy URLs / Engagement tools.
            r.context_menu(|ui| {
                crate::engagement::site_map_menu(ui, app, origin, &full, None, ids);
            });
        });
    } else {
        let id = ids(origin, &full);
        egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, false)
            .show_header(ui, |ui| {
                let r = ui.selectable_label(sel, text);
                dot(ui);
                if r.clicked() {
                    *picked = Some((origin.to_string(), full.clone()));
                }
                r.context_menu(|ui| {
                    let folder = Some(node);
                    crate::engagement::site_map_menu(ui, app, origin, &full, folder, ids);
                });
            })
            .body(|ui| {
                for (child, n) in node.children.iter() {
                    draw_site_node(
                        ui,
                        app,
                        picked,
                        ids,
                        scope_set,
                        origin,
                        &full,
                        child,
                        n,
                        depth + 1,
                    );
                }
            });
    }
}

/// The Contents tab names of View > Tab view.
pub(crate) const SITE_TABS: [&str; 2] = ["Contents", "Request and response"];

/// Which of (the Contents table, the messages) are on screen.
pub(crate) fn site_view_parts(tabs: bool, tab: usize) -> (bool, bool) {
    if tabs {
        (tab == 0, tab != 0)
    } else {
        (true, true)
    }
}

fn site_part_sizes(table: bool, messages: bool) -> (egui_extras::Size, egui_extras::Size) {
    use egui_extras::Size;
    match (table, messages) {
        (true, false) => (Size::remainder(), Size::exact(0.0)),
        (false, _) => (Size::exact(0.0), Size::remainder()),
        (true, true) => (Size::relative(0.45), Size::remainder()),
    }
}

/// Put what came in since the last frame into a site map window's rows, or
/// make them anew (another node, order or site map), on a worker thread when
/// there are many.
fn update_site_rows(
    ctx: &egui::Context,
    shared: &std::sync::Arc<net::Shared>,
    (rows, build): (
        &mut std::sync::Arc<crate::site_rows::SiteRows>,
        &mut crate::background_view::Build<crate::site_rows::SiteRows>,
    ),
    multi: &mut table::MultiSelect,
    name: &'static str,
    shown: crate::site_rows::Shown,
    contents: &std::sync::Arc<crate::site_map::SiteContents>,
) {
    match rows.unread(&shown, contents) {
        Some(0) => {}
        Some(n) if n <= crate::background_view::FRAME_ROWS => {
            // Not shared between frames.
            if let Some(rows) = std::sync::Arc::get_mut(rows) {
                rows.take_in(contents, &Items::of(shared), &Default::default());
            }
        }
        _ => {
            let key = format!("{shown:?}|{}", contents.made);
            let (from, n) = (contents.clone(), contents.len());
            let shared = shared.clone();
            let make = move |stop: &crate::background_view::Stop| {
                crate::site_rows::SiteRows::new(shown, &from, &Items::of(&shared), stop)
            };
            if let Some(made) = build.get(ctx, name, &key, n, make) {
                multi.retain_visible(&made.keys);
                let old = std::mem::replace(rows, std::sync::Arc::new(made));
                let n = old.keys.len();
                crate::background_view::free(old, n);
            }
        }
    }
}

/// What a Contents row menu asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RowPick {
    Command(&'static str),
    Tool(crate::engagement::Tool),
}

/// What happened in a Contents table this frame.
#[derive(Default)]
struct TableClicks {
    pick: Option<(bool, u64)>,
    /// The row's key, Ctrl and Shift.
    click: Option<(u64, bool, bool)>,
    menu: Option<(u64, RowPick)>,
}

/// A site map Contents table with its row menu, for the Target tab and the
/// second window alike.
#[expect(
    clippy::too_many_arguments,
    reason = "the parameters are one call's inputs; a struct would only move the list to the call sites"
)]
fn site_contents_table(
    ui: &mut Ui,
    id: &str,
    shared: &std::sync::Arc<net::Shared>,
    items: &Items,
    rows: &[crate::site_rows::SiteRow],
    order: &[u64],
    st: &mut table::TableState,
    sel: Option<(bool, u64)>,
    multi: &table::MultiSelect,
    team: &crate::team_ui::RowMap,
    job_free: bool,
    tab_view: &mut bool,
) -> TableClicks {
    let cols = site_contents_columns();
    let mut out = TableClicks::default();
    let h = ui.available_height();
    let view = st.view();
    table::table_body(ui, id, &cols, rows, st, 19.0, h, &mut |row, ui| {
        let Some(item) = items.row(row.key) else {
            return missing_row(ui, 19.0);
        };
        let (entry, is_in) = (item.listed(), item.is_in());
        let (is_crawl, e) = (row.key.0, &*entry);
        let rr = egui::Rect::from_min_size(ui.cursor().min, egui::vec2(ui.available_width(), 19.0));
        let key = site_key((is_crawl, e.id));
        // With a team session the server's annotations are the history's.
        let from_team = team.is_active() && !is_crawl;
        let highlight = if from_team {
            team.highlight_of(e.item_uuid.as_deref())
        } else {
            e.highlight
        };
        let selected = sel == Some((is_crawl, e.id)) || multi.ids.contains(&key);
        if selected {
            ui.painter().rect_filled(rr, 0.0, theme::selection_bg());
            highlight_strip(ui, rr, highlight);
        } else if let Some(k) = highlight {
            ui.painter().rect_filled(rr, 0.0, highlight_colours(k).0);
        }
        let ink = highlight
            .filter(|_| !selected)
            .map(|k| highlight_colours(k).1);
        let note = if from_team {
            team.note_of(e.item_uuid.as_deref())
        } else {
            e.note.as_deref()
        };
        let row = ui
            .horizontal(|ui| {
                let params = if e.params {
                    theme::icon::CHECK.to_string()
                } else {
                    String::new()
                };
                let mime = crate::history_filter::HistoryFilter::burp_mime_of(e);
                table::cells(
                    ui,
                    &cols,
                    &view,
                    19.0,
                    &[
                        (0, history_host(e), ink),
                        (1, e.method.clone(), ink),
                        (2, e.path.clone(), ink),
                        (3, params, ink),
                        (4, e.status.clone(), ink),
                        (5, e.resp_len.to_string(), ink),
                        (6, mime.to_string(), ink),
                        (7, e.title.clone(), ink),
                        (8, note.unwrap_or_default().to_string(), ink),
                        (9, crate::timefmt::history_time(e.ts), ink),
                    ],
                );
            })
            .response
            .interact(egui::Sense::click());
        if row.clicked() {
            out.pick = Some((is_crawl, e.id));
            let m = ui.input(|i| i.modifiers);
            out.click = Some((key, m.command, m.shift));
        }
        if !is_in {
            // A command would act on an item without its messages.
            return;
        }
        row.context_menu(|ui| {
            ui.set_min_width(240.0);
            let targets = multi.targets(order, key);
            let n = targets.len();
            let head = if n > 1 {
                format!("{n} items selected")
            } else {
                format!("{}{}", history_host(e), e.path)
            };
            ui.label(RichText::new(head).strong().size(12.5));
            ui.separator();
            let mut command = None;
            // Burp's Contents row menu, in its order
            // (qa/ui-gap-2026-12-22): scope, scans, Send to, Record an issue,
            // the browser items, then SITE_MENU_TAIL.
            for &(label, cmd) in SITE_MENU {
                if label.is_empty() {
                    ui.separator();
                } else if ui.button(site_menu_label(label, n)).clicked() {
                    command = Some(RowPick::Command(cmd));
                    ui.close();
                }
            }
            ui.separator();
            // #1335: Burp's "Record an issue" takes "one or more rows in
            // Target > Site map".
            match crate::manual_issue_ui::record_menu(ui, true, e.resp_raw.is_some()) {
                Some(crate::manual_issue_ui::Pick::Create) => {
                    command = Some(RowPick::Command("issue_create"));
                }
                Some(crate::manual_issue_ui::Pick::AddTo) => {
                    command = Some(RowPick::Command("issue_add"));
                }
                None => {}
            }
            ui.separator();
            // The browser items name one stored history item: a crawler's
            // row has no history id, and several rows have several.
            let one_history_row = n <= 1 && !is_crawl;
            if ui
                .add_enabled(
                    one_history_row && e.resp_raw.is_some(),
                    egui::Button::new("Open response in browser"),
                )
                .clicked()
            {
                command = Some(RowPick::Command("show_browser"));
                ui.close();
            }
            ui.add_enabled_ui(one_history_row, |ui| {
                ui.menu_button("Request in browser", |ui| {
                    if ui.button("In original session").clicked() {
                        command = Some(RowPick::Command("req_browser_original"));
                        ui.close();
                    }
                    if ui.button("In current session").clicked() {
                        command = Some(RowPick::Command("req_browser"));
                        ui.close();
                    }
                });
            });
            ui.separator();
            for &(label, cmd) in SITE_MENU_TAIL {
                match cmd {
                    "" => {
                        ui.separator();
                    }
                    "engagement" => {
                        ui.menu_button(label, |ui| {
                            if let Some(tool) =
                                crate::engagement::engagement_menu(ui, job_free, true)
                            {
                                command = Some(RowPick::Tool(tool));
                            }
                        });
                    }
                    "highlight" => {
                        ui.menu_button(label, |ui| {
                            for (k, name) in HIGHLIGHT_NAMES.iter().enumerate() {
                                let (bg, _) = highlight_colours(k as u8);
                                if ui.add(egui::Button::new(*name).fill(bg)).clicked() {
                                    command = Some(RowPick::Command(HIGHLIGHT_CMDS[k]));
                                    ui.close();
                                }
                            }
                            if ui.button("None").clicked() {
                                command = Some(RowPick::Command("hl_none"));
                                ui.close();
                            }
                        });
                    }
                    "view" => crate::engagement::view_menu(ui, tab_view),
                    _ => {
                        if ui.button(site_menu_label(label, n)).clicked() {
                            command = Some(RowPick::Command(cmd));
                            ui.close();
                        }
                    }
                }
            }
            let of = targets.clone();
            crate::ext_menu::site_submenu(ui, shared, "SITE_MAP_TABLE", &of, |shared| {
                let items = Items::of(shared);
                let entry = |key: u64| {
                    let crawled = key & SITE_KEY_CRAWL != 0;
                    Some((crawled, items.entry((crawled, key & !SITE_KEY_CRAWL))?))
                };
                (targets.into_iter().filter_map(entry))
                    .take(crate::ext_menu::SITE_ITEMS + 1)
                    .collect()
            });
            ui.separator();
            crate::table::copy_menu(ui);
            if let Some(command) = command {
                out.menu = Some((key, command));
            }
        });
    });
    out
}

/// Run `run` on the clicked item once its messages are at hand.
fn on_clicked(
    app: &mut App,
    clicked: &net::HistEntry,
    run: impl FnOnce(&mut App, &net::HistEntry) + Send + 'static,
) {
    crate::item_commands::with_messages(app, vec![clicked.clone()], move |app, entry| {
        if let [e] = entry {
            run(app, e);
        }
    });
}

/// A row menu pick: `keys` are the rows it acts on, `key` the clicked one.
pub(crate) fn run_site_menu(
    app: &mut App,
    ctx: &egui::Context,
    rows: &[crate::site_rows::SiteRow],
    keys: &[u64],
    key: u64,
    pick: RowPick,
) {
    let items = Items::of(&app.shared);
    let Some(clicked) = rows
        .iter()
        .find(|r| site_key(r.key) == key)
        .and_then(|r| items.entry(r.key))
    else {
        return;
    };
    let origin = history_host(&clicked);
    let cmd = match pick {
        RowPick::Tool(crate::engagement::Tool::CsrfPoc) => {
            return on_clicked(app, &clicked, |app, e| {
                app.hist.csrf_poc = Some(csrf_poc_html(e));
            });
        }
        RowPick::Tool(crate::engagement::Tool::SmugglingProbe) => {
            return on_clicked(app, &clicked, |app, e| {
                let window = &mut app.eng.smuggling;
                window.open_for(e.https, &e.host, e.port, &e.req_raw);
            });
        }
        // A row has its own message to read the schema and headers from.
        RowPick::Tool(crate::engagement::Tool::GraphqlOperations) => {
            return on_clicked(app, &clicked, |app, e| {
                app.eng.graphql.open_for(Some(e), "");
            });
        }
        RowPick::Tool(tool) => {
            crate::engagement::run_engagement_tool(app, tool, &origin, &clicked.path);
            return;
        }
        RowPick::Command(cmd) => cmd,
    };
    let targets = || {
        let picked: Vec<(bool, net::HistRow)> = rows
            .iter()
            .filter(|r| keys.contains(&site_key(r.key)))
            .filter_map(|r| Some((r.key.0, items.entry(r.key)?)))
            .collect();
        let all: Vec<(bool, &net::HistEntry)> = picked.iter().map(|(c, e)| (*c, &**e)).collect();
        site_selection_entries(&all, keys)
    };
    match cmd {
        "copy_url" => {
            let urls: Vec<String> = targets().iter().map(crate::site_index::url_of).collect();
            ctx.copy_text(urls.join("\n"));
        }
        "copy_curl" => {
            let ctx = ctx.clone();
            crate::item_commands::with_messages(app, targets(), move |_, entries| {
                let all: Vec<String> = entries.iter().map(curl_command_of).collect();
                ctx.copy_text(all.join("\n"));
            });
        }
        "copy_links" => {
            let ctx = ctx.clone();
            crate::item_commands::with_messages(app, targets(), move |_, entries| {
                let all: Vec<String> = (entries.iter())
                    .map(links_in_response)
                    .filter(|l| !l.is_empty())
                    .collect();
                ctx.copy_text(all.join("\n"));
            });
        }
        "delete" => {
            let (history_ids, crawl_ids) = split_site_keys(keys);
            delete_site_rows(app, &history_ids, &crawl_ids);
        }
        "notes" => {
            let team = crate::team_ui::row_map(app);
            let text = if team.is_active() && clicked.item_uuid.is_some() {
                (team.my_note_of(clicked.item_uuid.as_deref())).to_string()
            } else {
                clicked.note.clone().unwrap_or_default()
            };
            app.target.note_edit = Some(crate::target_view::NoteEdit {
                keys: keys.to_vec(),
                text,
            });
        }
        "hl_none" => annotate_site_rows(app, keys, &Annotation::Highlight(None)),
        hl if hl.starts_with("hl_") => {
            let k = HIGHLIGHT_CMDS
                .iter()
                .position(|c| *c == hl)
                .map(|k| k as u8);
            annotate_site_rows(app, keys, &Annotation::Highlight(k));
        }
        "compare" => app.eng.compare.open_for(&origin, &clicked.path),
        "new_window" => app.target.open_window(),
        "docs" => app.tab = Tab::Discover,
        _ => site_rows_command(app, &targets(), cmd),
    }
}

/// The history ids and the crawler item ids among site map row keys.
fn split_site_keys(keys: &[u64]) -> (Vec<u64>, Vec<u64>) {
    let (crawl, history): (Vec<u64>, Vec<u64>) =
        keys.iter().partition(|k| **k & SITE_KEY_CRAWL != 0);
    (history, crawl.iter().map(|k| k & !SITE_KEY_CRAWL).collect())
}

/// A note or a highlight given to site map rows.
pub(crate) enum Annotation {
    Note(Option<String>),
    Highlight(Option<u8>),
}

impl Annotation {
    fn apply(&self, e: &mut net::HistEntry) {
        match self {
            Annotation::Note(note) => e.note = note.clone(),
            Annotation::Highlight(k) => e.highlight = *k,
        }
    }
}

/// Annotate site map rows. A row from Proxy history is the history's own row,
/// so both show the same note and highlight.
pub(crate) fn annotate_site_rows(app: &mut App, keys: &[u64], change: &Annotation) {
    let (history_ids, crawl_ids) = split_site_keys(keys);
    for id in history_ids {
        let uuid = app
            .shared
            .history
            .entry(id)
            .and_then(|e| e.item_uuid.clone());
        let by_team = uuid.is_some_and(|uuid| match change {
            Annotation::Note(note) => {
                crate::team_ui::add_note(app, &uuid, note.as_deref().unwrap_or(""))
            }
            Annotation::Highlight(k) => crate::team_ui::set_highlight(app, &[&uuid], *k),
        });
        if !by_team {
            app.shared.history.update(id, |e| change.apply(e));
            app.hist.cache.invalidate();
        }
    }
    for id in crawl_ids {
        app.shared.crawl.items.update(id, |e| change.apply(e));
    }
}

/// The site map's own windows, drawn on every tab: the second site map
/// window and the note editor.
pub(crate) fn site_map_windows(app: &mut App, ctx: &egui::Context) {
    second_site_window(app, ctx);
    site_note_window(app, ctx);
}

fn site_note_window(app: &mut App, ctx: &egui::Context) {
    let Some(edit) = app.target.note_edit.as_mut() else {
        return;
    };
    let mut open = true;
    let (mut save, mut cancel) = (false, false);
    crate::dialog::window("Add notes")
        .id(egui::Id::unique("site_note"))
        .default_pos(crate::theme::window_pos(ctx))
        .resizable(false)
        .show_dialog(ctx, &mut open, |ui| {
            if edit.keys.len() > 1 {
                ui.label(format!("{} items selected", edit.keys.len()));
            }
            ui.add(egui::TextEdit::singleline(&mut edit.text).desired_width(360.0));
            ui.horizontal(|ui| {
                save = ui.button("OK").clicked();
                cancel = ui.button("Cancel").clicked();
            });
        });
    if save {
        if let Some(edit) = app.target.note_edit.take() {
            let note = Some(edit.text).filter(|t| !t.trim().is_empty());
            annotate_site_rows(app, &edit.keys, &Annotation::Note(note));
        }
    } else if cancel || !open {
        app.target.note_edit = None;
    }
}

fn second_site_window(app: &mut App, ctx: &egui::Context) {
    if app.target.window.is_none() {
        return;
    }
    app.bambdas.ensure_loaded();
    let loading = refresh_site_contents(app, ctx);
    let Some(mut w) = app.target.window.take() else {
        return;
    };
    let mut open = true;
    crate::dialog::panel("Site map")
        .id(egui::Id::unique("site_map_window"))
        .default_pos(crate::theme::window_pos(ctx))
        .default_size(egui::vec2(900.0, 560.0))
        .show_panel(ctx, &mut open, |ui| {
            site_window_body(app, ui, &mut w, loading);
        });
    // Put back over a new one the window's own menu may have asked for.
    app.target.window = open.then_some(w);
}

/// The part of the site map tree that leads to an item or link whose URL
/// holds `query` (the Search box of the second window).
pub(crate) fn site_tree_matching(
    contents: &crate::site_map::SiteContents,
    items: &Items,
    query: &str,
) -> std::collections::BTreeMap<String, crate::site_map::MapNode> {
    use crate::site_map::{MapNode, path_segments};
    let childless = |n: &MapNode| MapNode {
        children: Default::default(),
        requested: n.requested,
        worst: n.worst,
        in_scope: n.in_scope,
    };
    let query = query.trim().to_ascii_lowercase();
    let items = contents
        .items()
        .filter_map(|key| items.row(key))
        .map(|e| (crate::site_index::origin_of(&e), e.path().to_string()));
    let mut out = std::collections::BTreeMap::new();
    for (origin, path) in items.chain(contents.links.iter().cloned()) {
        if !format!("{origin}{path}")
            .to_ascii_lowercase()
            .contains(&query)
        {
            continue;
        }
        let Some(mut from) = contents.tree.get(&origin) else {
            continue;
        };
        let mut into = out.entry(origin).or_insert_with(|| childless(from));
        for segment in path_segments(&path) {
            let Some(next) = from.children.get(&segment) else {
                break;
            };
            from = next;
            into = (into.children).get_or_insert_with(&segment, || childless(next));
        }
    }
    out
}

/// The rows whose URL holds `query`, in their order.
pub(crate) fn site_rows_matching(
    rows: &[crate::site_rows::SiteRow],
    items: &Items,
    query: &str,
) -> Vec<crate::site_rows::SiteRow> {
    let query = query.trim().to_ascii_lowercase();
    rows.iter()
        .filter(|r| {
            items.row(r.key).is_some_and(|e| {
                crate::site_index::url_of(&e)
                    .to_ascii_lowercase()
                    .contains(&query)
            })
        })
        .cloned()
        .collect()
}

fn site_window_body(
    app: &mut App,
    ui: &mut Ui,
    w: &mut crate::target_view::SiteWindow,
    loading: bool,
) {
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut w.filter)
                .hint_text("Search")
                .desired_width(260.0),
        );
        if loading {
            ui.spinner();
        }
    });
    let contents = app.target.site_cache.rows().clone();
    let scope_set = app.shared.scope.lock().narrows();
    // Pruned again only when the contents, their marks or the text change.
    if w.filter.trim().is_empty() {
        w.filtered_tree = None;
    } else if !w.filtered_tree.as_ref().is_some_and(|t| {
        t.version == contents.version && t.marked == contents.marked() && t.filter == w.filter
    }) {
        w.filtered_tree = Some(crate::target_view::FilteredTree {
            version: contents.version,
            marked: contents.marked().to_string(),
            filter: w.filter.clone(),
            nodes: std::sync::Arc::new(site_tree_matching(
                &contents,
                &Items::of(&app.shared),
                &w.filter,
            )),
        });
    }
    let pruned = w.filtered_tree.as_ref().map(|t| t.nodes.clone());
    let tree_w = (ui.available_width() * 0.28).clamp(160.0, 360.0);
    egui_extras::StripBuilder::new(ui)
        .size(egui_extras::Size::exact(tree_w))
        .size(egui_extras::Size::remainder())
        .horizontal(|mut strip| {
            strip.cell(|ui| {
                egui::ScrollArea::both()
                    .id_salt("site_window_tree")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.spacing_mut().interact_size.y = 18.0;
                        crate::engagement::open_expanded_folders(ui.ctx());
                        let mut picked = w.node.clone();
                        let ids = crate::engagement::window_folder_id;
                        for (origin, node) in pruned.as_deref().unwrap_or(&contents.tree) {
                            draw_site_node(
                                ui,
                                app,
                                &mut picked,
                                ids,
                                scope_set,
                                origin,
                                "/",
                                "",
                                node,
                                0,
                            );
                        }
                        w.links.node_picked(&w.node, &picked);
                        w.node = picked;
                    });
            });
            strip.cell(|ui| site_window_contents(app, ui, w, &contents));
        });
}

fn site_window_contents(
    app: &mut App,
    ui: &mut Ui,
    w: &mut crate::target_view::SiteWindow,
    contents: &std::sync::Arc<crate::site_map::SiteContents>,
) {
    let (origin, prefix) = w.node.clone().unwrap_or_default();
    let shown = crate::site_rows::Shown {
        origin,
        prefix,
        sort_col: w.table.sort_col,
        sort_asc: w.table.sort_asc,
    };
    update_site_rows(
        ui.ctx(),
        &app.shared,
        (&mut w.rows, &mut w.rows_build),
        &mut w.multi,
        "site-window-rows",
        shown.clone(),
        contents,
    );
    let items = Items::of(&app.shared);
    let current = w.rows.unread(&shown, contents) == Some(0);
    (w.links).follow(contents, &w.node, &w.rows, current, &items, &mut w.entry);
    // Filtered again only when the rows or the text change.
    let at = std::sync::Arc::as_ptr(&w.rows) as usize;
    let count = w.rows.keys.len();
    if w.filter.trim().is_empty() {
        w.filtered = None;
    } else if !w.filtered.as_ref().is_some_and(|f| {
        f.made == contents.made && f.from.0 == at && f.from.1 == count && f.from.2 == w.filter
    }) {
        let rows = site_rows_matching(&w.rows.rows, &items, &w.filter);
        let keys = rows.iter().map(|r| site_key(r.key)).collect();
        w.filtered = Some(crate::target_view::FilteredRows {
            made: contents.made,
            from: (at, count, w.filter.clone()),
            rows,
            keys,
        });
    }
    let all = w.rows.clone();
    let filtered = w.filtered.take();
    let (rows, order): (&[crate::site_rows::SiteRow], &[u64]) = match &filtered {
        Some(f) => (&f.rows, &f.keys),
        None => (&all.rows, &all.keys),
    };
    let tabs = app.target.site_tabs;
    if tabs && let Some(tab) = sub_tabs(ui, &SITE_TABS, w.tab) {
        w.tab = tab;
    }
    let (show_table, show_messages) = site_view_parts(tabs, w.tab);
    let (table_size, message_size) = site_part_sizes(show_table, show_messages);
    let team = crate::team_ui::row_map(app);
    let job_free = app.eng.job.is_none();
    let mut tab_view = tabs;
    let mut clicks = TableClicks::default();
    egui_extras::StripBuilder::new(ui)
        .size(table_size)
        .size(message_size)
        .vertical(|mut col| {
            col.cell(|ui| {
                if show_table {
                    let found = w.links.height(rows.len(), ui);
                    let size = ui.available_size() - egui::vec2(0.0, found);
                    if !rows.is_empty() || found == 0.0 {
                        let table = |ui: &mut Ui| {
                            site_contents_table(
                                ui,
                                "site_window_contents",
                                &app.shared,
                                &items,
                                rows,
                                order,
                                &mut w.table,
                                w.entry.filter(|_| w.links.shown().is_none()),
                                &w.multi,
                                &team,
                                job_free,
                                &mut tab_view,
                            )
                        };
                        clicks = ui.allocate_ui(size, table).inner;
                    }
                    if found > 0.0
                        && let Some((e, cmd)) = w.links.show(ui, "site_window_links", contents)
                    {
                        site_rows_command(app, &[e], cmd);
                    }
                }
            });
            col.cell(|ui| {
                if !show_messages {
                    return;
                }
                let found = w.links.shown();
                let only_found = found.is_some();
                let e = found
                    .or_else(|| contents.find_shown(&app.shared, w.entry?))
                    .filter(|e| crate::detail_view::at_hand(&app.shared, e));
                let (req, resp) = site_messages(e.as_deref());
                let menu = e.as_deref().map(|e| {
                    let crawled = w.entry.is_some_and(|key| key.0);
                    let menu = ViewMenu::new(app, "Target", || e.clone());
                    if only_found {
                        menu
                    } else {
                        menu.row_of(crawled)
                    }
                });
                w.req_pane.stable = e.as_ref().and_then(|e| e.req_raw.stored_identity());
                w.resp_pane.stable = resp.as_ref().and_then(|b| b.stored_identity());
                w.resp_pane.for_page(|| e.as_deref().map(page_source));
                let h = ui.available_height();
                ui.columns(2, |c| {
                    crate::view_menu::pane(
                        menu.as_ref(),
                        &mut c[0],
                        "site_window_req",
                        req.as_deref(),
                        &mut w.req_pane,
                        false,
                        h,
                        resp.is_some(),
                    );
                    crate::view_menu::pane(
                        menu.as_ref(),
                        &mut c[1],
                        "site_window_resp",
                        resp.as_deref(),
                        &mut w.resp_pane,
                        true,
                        h,
                        resp.is_some(),
                    );
                });
                if let Some(menu) = menu {
                    menu.finish(app, ui.ctx());
                }
            });
        });
    app.target.site_tabs = tab_view;
    if clicks.pick.is_some() {
        w.entry = clicks.pick;
        w.links.leave();
    }
    if let Some((key, ctrl, shift)) = clicks.click {
        w.multi.click(order, key, ctrl, shift);
    }
    if let Some((key, pick)) = clicks.menu {
        let keys = w.multi.targets(order, key);
        run_site_menu(app, ui.ctx(), rows, &keys, key, pick);
    }
    w.filtered = filtered;
}

/// The site map Contents columns, Burp's set and order (#952): "Notes" (the
/// row's note) and "Time requested".
pub(crate) fn site_contents_columns() -> [table::Column; 10] {
    [
        table::Column::new("Host", 170.0),
        table::Column::new("Method", 56.0),
        table::Column::new("URL", 260.0),
        table::Column::new("Params", 54.0),
        table::Column::new("Status code", 80.0),
        table::Column::new("Length", 60.0),
        table::Column::new("MIME type", 70.0),
        table::Column::new("Title", 160.0),
        table::Column::new("Notes", 140.0),
        table::Column::new("Time requested", 150.0),
    ]
}

/// The Contents row menu up to "Record an issue": label and command ("" is
/// a separator), in Burp 2026.11.3's order. A label is written for one row;
/// [`site_menu_label`] gives the wording for several.
pub(crate) const SITE_MENU: &[(&str, &str)] = &[
    ("Add to scope", "scope"),
    ("", ""),
    ("Scan", "scan"),
    ("Passive scan selected message", "passive"),
    ("Active scan selected message", "active"),
    ("", ""),
    ("Send to Intruder", "intruder"),
    ("Send to Repeater", "repeater"),
    ("Send to Sequencer", "sequencer"),
    ("Send to Comparer (request)", "cmp_req"),
    ("Send to Comparer (response)", "cmp_resp"),
    ("Send to Decoder", "decoder"),
    ("Send to Organizer", "organizer"),
    ("Send to Authorization", "authz"),
];

/// The rest of the Contents row menu, after the browser items. "engagement",
/// "highlight" and "view" are submenus.
pub(crate) const SITE_MENU_TAIL: &[(&str, &str)] = &[
    ("Engagement tools", "engagement"),
    ("", ""),
    ("Add notes", "notes"),
    ("Highlight", "highlight"),
    ("", ""),
    ("Delete item", "delete"),
    ("", ""),
    ("Copy URL", "copy_url"),
    ("Copy as curl command (bash)", "copy_curl"),
    ("Copy links in response", "copy_links"),
    ("Save item", "save_item"),
    ("", ""),
    ("Compare site maps", "compare"),
    ("", ""),
    ("View", "view"),
    (crate::engagement::NEW_SITE_WINDOW, "new_window"),
    ("", ""),
    ("Site map documentation", "docs"),
];

/// A Contents menu label for `n` selected rows.
pub(crate) fn site_menu_label(label: &str, n: usize) -> String {
    if n <= 1 {
        return label.to_string();
    }
    match label {
        "Passive scan selected message" => "Passive scan selected items".into(),
        "Active scan selected message" => "Active scan selected items".into(),
        "Delete item" => "Delete items".into(),
        "Copy URL" => "Copy URLs".into(),
        "Save item" => "Save items".into(),
        other => other.to_string(),
    }
}

/// #1335: the selected rows, in table order, for `keys` from `site_key`.
pub(crate) fn site_selection_entries(
    rows: &[(bool, &net::HistEntry)],
    keys: &[u64],
) -> Vec<net::HistEntry> {
    rows.iter()
        .filter(|&&(c, e)| keys.contains(&site_key((c, e.id))))
        .map(|&(_, e)| e.clone())
        .collect()
}

/// #1335: a site map Contents menu command on the selected rows. Scope,
/// scan and passive scan work from each row's own messages, so crawler
/// rows and history rows are treated alike; Record an issue attaches every
/// row's request, with its response when it has one, and prefills from the
/// first row in table order (as the HTTP history does, #1333).
fn site_rows_command(app: &mut App, entries: &[net::HistEntry], cmd: &str) {
    // The scans read their items on threads of their own.
    if crate::item_commands::reads_messages(cmd) && !matches!(cmd, "scan" | "passive" | "active") {
        let cmd = cmd.to_string();
        crate::item_commands::with_messages(app, entries.to_vec(), move |app, entries| {
            site_rows_command_now(app, entries, &cmd);
        });
    } else {
        site_rows_command_now(app, entries, cmd);
    }
}

/// [`site_rows_command`] on items whose messages are at hand, when `cmd`
/// needs them.
fn site_rows_command_now(app: &mut App, entries: &[net::HistEntry], cmd: &str) {
    let Some(first) = entries.first() else { return };
    match cmd {
        "issue_create" | "issue_add" => {
            let pick = if cmd == "issue_create" {
                crate::manual_issue_ui::Pick::Create
            } else {
                crate::manual_issue_ui::Pick::AddTo
            };
            if entries.len() == 1 {
                let request = crate::reqfmt::request_for_tools(&first.req_raw);
                let request = util::restore_binary_body(request.as_bytes());
                let response = first.resp_raw.as_deref();
                crate::manual_issue_ui::open_for_entry(app, pick, first, &request, response);
            } else {
                history::record_issue_on(app, pick, entries);
            }
        }
        "scope" | "scan" | "passive" | "cmp_req" | "cmp_resp" | "authz" => {
            history::bulk_history_command(app, entries, cmd)
        }
        // "Active scan selected message": the audit of each row, as "Scan"
        // starts it.
        "active" => history::bulk_history_command(app, entries, "scan"),
        // From the rows' own messages: a crawler row is not in the history.
        "intruder" | "repeater" | "organizer" | "sequencer" | "decoder" => {
            for e in entries {
                entry_command(app, e, cmd, "Target");
            }
        }
        // One stored history item in the browser (the menu offers these for
        // a single history row only).
        "show_browser" => {
            app.hist.browser_url = Some((
                "Show response in browser".into(),
                net::browser_link(&app.shared, &format!("/show/{}", first.id)),
            ))
        }
        "req_browser" => {
            app.hist.browser_url = Some((
                "Request in browser".into(),
                net::browser_link(&app.shared, &format!("/repeat/{}", first.id)),
            ))
        }
        "req_browser_original" => {
            app.hist.browser_url = Some((
                "Request in browser (original session)".into(),
                net::browser_link(
                    &app.shared,
                    &format!("/repeat/{}?session=original", first.id),
                ),
            ))
        }
        "save_item" => {
            crate::save_as::ask(entries.iter().map(history::saved_item).collect());
        }
        _ => {}
    }
}

#[cfg(test)]
mod site_selection_tests {
    use super::*;
    use crate::site_map::path_segments;
    use crate::site_rows::site_sort_key;

    /// #951: query variants share one tree node and are its Contents rows.
    #[test]
    fn query_variants_share_one_node() {
        for q in ["?case=alpha", "?case=delta", "?case=regexed9", ""] {
            assert_eq!(path_segments(&format!("/mr-probe{q}")), ["mr-probe"]);
        }
        assert_eq!(path_segments("/a/b.php?x=1#f"), ["a/", "b.php"]);
        assert!(crate::site_map::node_holds(
            "/mr-probe?case=alpha",
            "/mr-probe"
        ));
        assert!(crate::site_map::node_holds("/mr-probe", "/mr-probe"));
        assert!(!crate::site_map::node_holds("/mr-probe2", "/mr-probe"));
        assert!(crate::site_map::node_holds("/a/b?x", "/a/"));
    }

    /// #952: Burp's Contents columns, Notes and Time requested included.
    #[test]
    fn contents_columns_match_burp() {
        let names: Vec<_> = site_contents_columns()
            .iter()
            .map(|c| c.label.clone())
            .collect();
        assert_eq!(
            names,
            [
                "Host",
                "Method",
                "URL",
                "Params",
                "Status code",
                "Length",
                "MIME type",
                "Title",
                "Notes",
                "Time requested",
            ]
        );
    }

    /// #952: Time requested sorts by time, not by its text (a later day
    /// can read "smaller" as text).
    #[test]
    fn time_requested_sorts_by_time() {
        let at = |ts| net::HistEntry {
            ts,
            ..Default::default()
        };
        let (early, late) = (at(9), at(1_794_000_000));
        assert!(site_sort_key(&early, 9) < site_sort_key(&late, 9));
        let noted = net::HistEntry {
            note: Some("b".into()),
            ..Default::default()
        };
        assert_eq!(site_sort_key(&noted, 8), "b");
        // Params sorts by what the column shows (body parameters count).
        let body = net::HistEntry {
            path: "/login".into(),
            params: true,
            ..Default::default()
        };
        assert_eq!(site_sort_key(&body, 3), "true");
    }

    /// #1335: a multi-row selection keeps a crawler row and a history row
    /// with the same id apart, and hands the commands the selected rows in
    /// table order.
    #[test]
    fn multi_row_selection_keys_rows_by_source_and_keeps_table_order() {
        let entry = |id, path: &str| net::HistEntry {
            id,
            path: path.into(),
            ..Default::default()
        };
        let (h7, c7, h9) = (entry(7, "/hist7"), entry(7, "/crawl7"), entry(9, "/hist9"));
        assert_ne!(site_key((false, 7)), site_key((true, 7)));
        assert_eq!(site_key((false, 7)), 7);
        let rows = vec![(false, &h9), (true, &c7), (false, &h7)];
        let order: Vec<u64> = rows.iter().map(|&(c, e)| site_key((c, e.id))).collect();
        let mut multi = table::MultiSelect::default();
        multi.click(&order, site_key((false, 7)), false, false);
        multi.click(&order, site_key((false, 9)), true, false);
        // The crawler row with the same id is not selected.
        let picked = site_selection_entries(&rows, &multi.targets(&order, site_key((false, 7))));
        let paths: Vec<_> = picked.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["/hist9", "/hist7"]);
        // A right-click outside the selection acts on that row alone.
        let one = site_selection_entries(&rows, &multi.targets(&order, site_key((true, 7))));
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].path, "/crawl7");
        // Shift extends over every row between, crawler rows included.
        multi.click(&order, site_key((false, 9)), false, false);
        multi.click(&order, site_key((false, 7)), false, true);
        assert_eq!(
            site_selection_entries(&rows, &multi.targets(&order, site_key((true, 7)))).len(),
            3
        );
    }

    /// The menu's commands take crawler rows, which the history does not
    /// hold, and Undo puts both kinds back.
    #[test]
    fn row_commands_work_on_history_and_crawl_rows_with_the_same_id() {
        let shared = net::Shared::in_memory();
        let entry = |id, host: &str| net::HistEntry {
            id,
            host: host.into(),
            port: 80,
            method: "GET".into(),
            path: "/x".into(),
            req_raw: format!("GET /x HTTP/1.1\r\nHost: {host}\r\n\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        };
        shared
            .history
            .extend([entry(1, "h.test"), entry(2, "h2.test")]);
        shared
            .crawl
            .items
            .extend([entry(1, "c.test"), entry(2, "c2.test")]);
        let mut app = App::new(shared.clone());
        let rows = [entry(1, "h.test"), entry(1, "c.test")];
        site_rows_command(&mut app, &rows, "repeater");
        let hosts: Vec<_> = shared
            .repeaters
            .lock()
            .iter()
            .map(|r| r.host.clone())
            .collect();
        assert!(
            hosts.ends_with(&["h.test".into(), "c.test".into()]),
            "{hosts:?}"
        );
        site_rows_command(&mut app, &rows, "organizer");
        assert_eq!(shared.organizer().lock().items.len(), 2);

        let ids = |s: &webprobe_core::history::ProxyHistory| s.ids(Which::All, |_| true);
        assert_eq!(history::delete_site_rows(&mut app, &[1], &[2]), 2);
        assert_eq!(
            (ids(&shared.history), ids(&shared.crawl.items)),
            (vec![2], vec![1])
        );
    }

    /// A site map row from Proxy history is the history's row: its note and
    /// highlight show in both. A crawler's item is annotated in its own list.
    #[test]
    fn notes_and_highlights_go_to_the_rows_own_store() {
        let shared = net::Shared::in_memory();
        let entry = |id: u64| net::HistEntry {
            id,
            host: "h.test".into(),
            port: 80,
            ..Default::default()
        };
        shared.history.extend([entry(1), entry(2)]);
        shared.crawl.items.extend([entry(1)]);
        let mut app = App::new(shared.clone());
        let keys = [site_key((false, 2)), site_key((true, 1))];
        annotate_site_rows(&mut app, &keys, &Annotation::Highlight(Some(3)));
        annotate_site_rows(&mut app, &keys, &Annotation::Note(Some("seen".into())));
        let marks = |s: &webprobe_core::history::ProxyHistory| {
            let rows = s.every_row().into_iter();
            rows.map(|e| (e.highlight, e.note.clone()))
                .collect::<Vec<_>>()
        };
        let marked = (Some(3), Some("seen".to_string()));
        assert_eq!(marks(&shared.history), [(None, None), marked.clone()]);
        assert_eq!(marks(&shared.crawl.items), [marked]);
    }

    #[test]
    fn tab_view_shows_one_part_and_split_view_both() {
        assert_eq!(site_view_parts(false, 1), (true, true));
        assert_eq!(site_view_parts(true, 0), (true, false));
        assert_eq!(site_view_parts(true, 1), (false, true));
    }

    #[test]
    fn the_view_choice_is_kept_in_the_project() {
        let mut app = App::new(net::Shared::in_memory());
        app.target.site_tabs = true;
        let data = crate::project_io::project_snapshot(&mut app);
        assert_eq!(data.layout.site_map_tabs, Some(true));
        let mut other = App::new(net::Shared::in_memory());
        crate::project_io::apply_project(&mut other, &data, true);
        assert!(other.target.site_tabs);
    }

    #[test]
    fn the_second_windows_filter_keeps_the_rows_that_hold_the_text() {
        let shared = net::Shared::in_memory();
        let entry = |id: u64, path: &str| net::HistEntry {
            id,
            host: "h.test".into(),
            port: 80,
            path: path.into(),
            ..Default::default()
        };
        shared
            .history
            .extend([entry(1, "/Admin/users"), entry(2, "/public")]);
        let mut contents = crate::site_map::SiteContents::in_place_of(0);
        contents.follow(&shared, &crate::site_map::SiteFilter::default(), &|_| true);
        let items = Items::of(&shared);
        let rows = crate::site_rows::SiteRows::new(
            Default::default(),
            &contents,
            &items,
            &Default::default(),
        );
        let ids = |query: &str| {
            site_rows_matching(&rows.rows, &items, query)
                .iter()
                .map(|r| r.key.1)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(" admin "), [1]);
        assert_eq!(ids("h.test/p"), [2]);
        assert!(ids("none").is_empty());
    }

    /// The Contents row menu has Burp's entries in Burp's order
    /// (qa/ui-gap-2026-12-22), and each command does its work.
    #[test]
    fn the_contents_row_menu_follows_burp_and_its_commands_work() {
        let labels = |m: &[(&'static str, &'static str)]| -> Vec<&'static str> {
            m.iter()
                .map(|(l, _)| *l)
                .filter(|l| !l.is_empty())
                .collect()
        };
        assert_eq!(
            labels(SITE_MENU),
            [
                "Add to scope",
                "Scan",
                "Passive scan selected message",
                "Active scan selected message",
                "Send to Intruder",
                "Send to Repeater",
                "Send to Sequencer",
                "Send to Comparer (request)",
                "Send to Comparer (response)",
                "Send to Decoder",
                "Send to Organizer",
                "Send to Authorization",
            ]
        );
        assert_eq!(
            labels(SITE_MENU_TAIL),
            [
                "Engagement tools",
                "Add notes",
                "Highlight",
                "Delete item",
                "Copy URL",
                "Copy as curl command (bash)",
                "Copy links in response",
                "Save item",
                "Compare site maps",
                "View",
                "Show new site map window",
                "Site map documentation",
            ]
        );
        // Burp's Engagement tools, in Burp's order, lead the submenu.
        let tools: Vec<&str> = crate::engagement::ENGAGEMENT_TOOLS
            .iter()
            .map(|(label, ..)| *label)
            .take(9)
            .collect();
        assert_eq!(
            tools,
            [
                "Search",
                "Find comments",
                "Find scripts",
                "Find references",
                "Analyze target",
                "Discover content",
                "Schedule task",
                "Simulate manual testing",
                "Generate CSRF PoC",
            ]
        );
        assert_eq!(
            crate::engagement::SITE_VIEWS.map(|(label, _)| label),
            ["Split view", "Tab view"]
        );
        assert_eq!(site_menu_label("Delete item", 1), "Delete item");
        assert_eq!(site_menu_label("Delete item", 3), "Delete items");
        assert_eq!(
            site_menu_label("Passive scan selected message", 2),
            "Passive scan selected items"
        );
        assert_eq!(site_menu_label("Send to Decoder", 2), "Send to Decoder");

        let shared = net::Shared::in_memory();
        let entry = net::HistEntry {
            id: 7,
            host: "h.test".into(),
            port: 80,
            method: "GET".into(),
            path: "/x".into(),
            req_raw: b"GET /x HTTP/1.1\r\nHost: h.test\r\n\r\n".to_vec().into(),
            ..Default::default()
        };
        shared.history.push(entry.clone());
        let mut app = App::new(shared);
        let rows = [entry];
        let answer = |app: &App| {
            let (_, url) = app.hist.browser_url.as_ref().expect("a browser URL");
            let path = url.trim_start_matches("http://webprobe");
            net::browser_link_response(&app.shared, path)
        };
        site_rows_command(&mut app, &rows, "decoder");
        assert!(app.decoder.input.starts_with(b"GET /x HTTP/1.1"));
        assert!(app.shell.arrivals.contains(&Tab::Decoder));
        site_rows_command(&mut app, &rows, "sequencer");
        assert_eq!(app.sequencer.requests.len(), 1);
        site_rows_command(&mut app, &rows, "req_browser_original");
        let page = String::from_utf8(answer(&app).expect("the repeat")).unwrap();
        assert!(page.contains("Location: http://h.test/x\r\n"), "{page}");
        site_rows_command(&mut app, &rows, "show_browser");
        assert!(answer(&app).is_none(), "no response is stored");
    }
}

#[cfg(test)]
mod crawl_seed_match_tests {
    use super::seed_matches;

    /// #590: the seed `/app` covers `/app`, `/app/x` and `/app?q`, not `/apple`.
    #[test]
    fn seed_match_respects_path_boundaries() {
        let seed = "https://host/app";
        for key in [
            "https://host/app",
            "https://host/app/x",
            "https://host/app?q=1",
            "https://host/app#frag",
        ] {
            assert!(seed_matches(key, seed), "{key} is under {seed}");
        }
        for key in [
            "https://host/apple",
            "https://host/application/x",
            "https://host/ap",
            "https://other/app",
        ] {
            assert!(!seed_matches(key, seed), "{key} is not under {seed}");
        }
    }

    /// #590: a trailing slash on the seed is trimmed and the root seed still
    /// matches every path on its host, but not a longer host name.
    #[test]
    fn seed_match_handles_trailing_slash_and_root_seeds() {
        assert!(seed_matches("https://host/app", "https://host/app/"));
        assert!(seed_matches("https://host/app/x", "https://host/app/"));
        assert!(!seed_matches("https://host/apple", "https://host/app/"));
        assert!(seed_matches("https://host/", "https://host/"));
        assert!(seed_matches("https://host/a/b?x=1", "https://host/"));
        assert!(!seed_matches("https://hostile/x", "https://host/"));
    }

    /// #590: a non-default port is part of the host key and keeps matching.
    #[test]
    fn seed_match_keeps_port_forms_working() {
        let seed = "http://host:8080/app";
        assert!(seed_matches("http://host:8080/app", seed));
        assert!(seed_matches("http://host:8080/app/x", seed));
        assert!(!seed_matches("http://host:8080/apple", seed));
        assert!(!seed_matches("http://host:80801/app", "http://host:8080"));
        assert!(
            !seed_matches("http://host/app", seed),
            "another port is another origin"
        );
    }
}

#[cfg(test)]
mod dashboard_missing_task_tests {
    use super::*;

    fn task(id: u64, kind: crate::tasks::TaskKind) -> crate::tasks::ScanTask {
        crate::tasks::ScanTask {
            config_name: None,
            id,
            name: "t".into(),
            kind,
            state: crate::tasks::TaskState::Queued,
            done: 0,
            total: None,
            issues_found: 0,
            errors: 0,
            created: 0,
            finished: None,
        }
    }

    fn audited_row(id: u64) -> net::HistEntry {
        net::HistEntry {
            id,
            audited: true,
            host: "host".into(),
            path: "/x".into(),
            ..Default::default()
        }
    }

    /// `e` as the history lists it, which is what the cards are asked about.
    fn listed(e: net::HistEntry) -> webprobe_core::history::Row {
        let history = webprobe_core::history::ProxyHistory::default();
        let id = e.id;
        history.push(e);
        history.row(id).expect("the row just recorded")
    }

    /// #591: select a task, delete it: the card has no rows, not the
    /// live-audit set.
    #[test]
    fn a_removed_task_shows_no_rows() {
        let card = crate::dash_view::DashCard::Task(7);
        let row = listed(audited_row(1));
        let with_task = vec![task(7, crate::tasks::TaskKind::Audit(vec![audited_row(1)]))];
        let rows = task_rows(&with_task, card);
        assert!(card_row_matches(card, &rows, &row), "its own item shows");
        // The task is deleted; the selection still names it.
        let rows = task_rows(&[], card);
        assert_eq!(rows, TaskRows::Missing);
        assert!(
            !card_row_matches(card, &rows, &row),
            "an audited row must not appear for a missing task"
        );
    }

    /// The live cards keep their meaning.
    #[test]
    fn live_cards_are_unchanged() {
        let audited = listed(audited_row(1));
        let plain = listed(net::HistEntry {
            audited: false,
            ..audited_row(2)
        });
        assert_eq!(
            task_rows(&[], crate::dash_view::DashCard::Audit),
            TaskRows::NotATask
        );
        assert!(card_row_matches(
            crate::dash_view::DashCard::Crawl,
            &TaskRows::NotATask,
            &plain
        ));
        assert!(card_row_matches(
            crate::dash_view::DashCard::Audit,
            &TaskRows::NotATask,
            &audited
        ));
        assert!(!card_row_matches(
            crate::dash_view::DashCard::Direct,
            &TaskRows::NotATask,
            &plain
        ));
    }
}

/// The site map row's messages as its Request pane, Response pane and
/// Inspector show them: the request in origin form, as Burp shows it.
pub(crate) fn site_messages(
    e: Option<&net::HistEntry>,
) -> (
    Option<std::borrow::Cow<'_, [u8]>>,
    Option<webprobe_core::body::Body>,
) {
    (
        e.map(|e| util::origin_form(&e.req_raw)),
        e.and_then(|e| e.resp_raw.clone()),
    )
}

/// #956 review: the Inspector's width in the site map's message area of
/// `avail` points. Each message pane keeps at least `SITE_PANE_MIN`; the
/// Inspector takes up to 260 of what is left, or nothing when less than
/// 160 would remain.
pub(crate) fn site_inspector_width(avail: f32, open: bool) -> f32 {
    const SITE_PANE_MIN: f32 = 220.0;
    const DOCK: f32 = 26.0;
    if !open {
        return 0.0;
    }
    let room = avail - DOCK - 2.0 * SITE_PANE_MIN;
    if room < 160.0 { 0.0 } else { room.min(260.0) }
}

#[cfg(test)]
mod site_inspector_tests {
    use super::*;

    /// #956 acceptance: a site map row like the second evidence row from
    /// qa/target-evidence-r1 shows Burp's section counts in the Inspector
    /// (Request attributes 2, query 1, body 1, headers 6, response headers 3).
    #[test]
    fn site_map_inspector_counts_match_burps_evidence_row() {
        let req = b"POST /search?q=1 HTTP/1.1\r\nHost: lab.test\r\nUser-Agent: t\r\nAccept: */*\r\nAccept-Language: en\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 5\r\n\r\nterm=";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\nServer: lab\r\n\r\nok";
        let counts: Vec<(&str, usize)> = webprobe_core::inspector::sections(req, Some(resp))
            .into_iter()
            .map(|(s, rows)| (s.label(), rows.len()))
            .filter(|(_, n)| *n > 0)
            .collect();
        assert_eq!(
            counts,
            vec![
                ("Request attributes", 2),
                ("Request query parameters", 1),
                ("Request body parameters", 1),
                ("Request headers", 6),
                ("Response headers", 3),
            ]
        );
    }

    /// #956 review: the Inspector is fed from the selected site map row, the
    /// same messages as its Request and Response panes (an absolute-form
    /// request shown in origin form), and shows that row's sections.
    #[test]
    fn site_map_inspector_reads_the_selected_rows_messages() {
        let e = net::HistEntry {
            req_raw: b"GET http://lab.test/a?x=1 HTTP/1.1\r\nHost: lab.test\r\n\r\n"
                .to_vec()
                .into(),
            resp_raw: Some(b"HTTP/1.1 200 OK\r\nServer: lab\r\n\r\n".to_vec().into()),
            ..Default::default()
        };
        let (req, resp) = site_messages(Some(&e));
        let req = req.expect("the row's request");
        assert!(req.starts_with(b"GET /a?x=1 HTTP/1.1"));
        let counts: Vec<(&str, usize)> = webprobe_core::inspector::sections(&req, resp.as_deref())
            .into_iter()
            .map(|(s, rows)| (s.label(), rows.len()))
            .filter(|(_, n)| *n > 0)
            .collect();
        assert!(
            counts.contains(&("Request query parameters", 1)),
            "{counts:?}"
        );
        assert!(counts.contains(&("Request headers", 1)), "{counts:?}");
        assert!(counts.contains(&("Response headers", 1)), "{counts:?}");
        assert_eq!(site_messages(None), (None, None));
    }

    /// #956 review: a narrow area keeps both message panes usable.
    #[test]
    fn the_inspector_gives_way_in_a_narrow_area() {
        assert_eq!(site_inspector_width(1400.0, true), 260.0);
        assert_eq!(site_inspector_width(1400.0, false), 0.0);
        assert_eq!(site_inspector_width(500.0, true), 0.0);
        let w = site_inspector_width(700.0, true);
        assert!(w > 0.0 && 700.0 - 26.0 - w >= 440.0, "{w}");
    }
}

#[cfg(test)]
mod audit_item_tests {
    use webprobe_core::scan::audit_record::{AuditRecord, Phase};

    /// #1031: the Insertion points pane lists the points, or says why
    /// there are none.
    #[test]
    fn the_insertion_points_pane_says_what_was_audited() {
        let done = AuditRecord {
            passive: Some(Phase::Done),
            active: Some(Phase::Done),
            points: vec![
                "value of the alpha request parameter".into(),
                "value of the beta request parameter".into(),
            ],
            ..AuditRecord::default()
        };
        assert_eq!(
            super::audit_points_text(Some(&done)),
            "value of the alpha request parameter\nvalue of the beta request parameter"
        );
        let none = AuditRecord {
            active: Some(Phase::Done),
            ..AuditRecord::default()
        };
        assert!(super::audit_points_text(Some(&none)).starts_with("None:"));
        let queued = AuditRecord {
            active: Some(Phase::Queued),
            ..AuditRecord::default()
        };
        assert_eq!(super::audit_points_text(Some(&queued)), "Not audited yet.");
        assert!(super::audit_points_text(None).starts_with("No active audit"));
    }
}

/// New scan > Session cookies (#1665), as typed or pasted with the
/// "Cookie:" of the header they came from.
pub(crate) fn new_scan_cookies(
    dash: &crate::DashView,
) -> Option<webprobe_core::crawl_login::SessionCookies> {
    let text = dash.new_scan_cookies.trim();
    let text = match text.get(..7) {
        Some(name) if name.eq_ignore_ascii_case("cookie:") => text[7..].trim(),
        _ => text,
    };
    (!text.is_empty()).then(|| webprobe_core::crawl_login::SessionCookies(text.to_string()))
}

/// New scan > Application login (#1154): credentials when a username is
/// given.
pub(crate) fn new_scan_login(
    dash: &crate::DashView,
) -> Option<webprobe_core::crawl_login::LoginCredentials> {
    let username = dash.new_scan_login_user.trim();
    (!username.is_empty()).then(|| webprobe_core::crawl_login::LoginCredentials {
        username: username.to_string(),
        password: dash.new_scan_login_pass.clone(),
    })
}

#[cfg(test)]
mod new_scan_tests {
    use super::*;

    /// #1665: session cookies are taken as typed or as a pasted header, and
    /// an empty field starts no session.
    #[test]
    fn session_cookies_are_read_with_or_without_the_header_name() {
        let mut dash = crate::DashView::default();
        assert!(new_scan_cookies(&dash).is_none());
        dash.new_scan_cookies = "  sid=1; b=2 ".into();
        assert_eq!(new_scan_cookies(&dash).unwrap().0, "sid=1; b=2");
        dash.new_scan_cookies = "Cookie: sid=1".into();
        assert_eq!(new_scan_cookies(&dash).unwrap().0, "sid=1");
        dash.new_scan_cookies = "é=1; x".into();
        assert_eq!(new_scan_cookies(&dash).unwrap().0, "é=1; x");
    }

    /// #1027: "Scan using HTTP & HTTPS" adds the other scheme for a URL on
    /// its default port; an explicit port, another scheme and "my specified
    /// protocols" keep the list as given.
    #[test]
    fn protocol_settings_add_the_other_scheme_on_default_ports() {
        let urls = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            with_protocols(
                urls(&[
                    "https://example.test/app",
                    "http://h.test:8080/",
                    "ftp://f.test/"
                ]),
                true
            ),
            urls(&[
                "https://example.test/app",
                "http://example.test/app",
                "http://h.test:8080/",
                "ftp://f.test/"
            ])
        );
        assert_eq!(
            with_protocols(urls(&["http://a.test/", "https://a.test/"]), true),
            urls(&["http://a.test/", "https://a.test/"]),
            "a twin already listed is not added twice"
        );
        assert_eq!(
            with_protocols(urls(&["http://[::1]/x"]), true),
            urls(&["http://[::1]/x", "https://[::1]/x"])
        );
        assert_eq!(
            with_protocols(urls(&["http://[::1]:81/"]), true),
            urls(&["http://[::1]:81/"])
        );
        assert_eq!(
            with_protocols(urls(&["https://example.test/"]), false),
            urls(&["https://example.test/"])
        );
    }

    /// #1027: the New scan form starts as Burp's does: HTTP & HTTPS and the
    /// default resource pool.
    #[test]
    fn new_scan_defaults_are_burps() {
        let d = crate::dash_view::DashView::default();
        assert!(d.new_scan_both_protocols);
        assert!(!d.new_scan_new_pool);
        assert_eq!(d.new_scan_existing_pool, None);
        assert_eq!(
            d.new_scan_pool.limit,
            webprobe_core::net::DEFAULT_SCAN_CONCURRENCY
        );
    }
}

fn message_search_form(ui: &mut Ui, search: &mut webprobe_core::project::MessageSearch) {
    ui.label(RichText::new("Filter by search term").strong());
    ui.add(
        egui::TextEdit::singleline(&mut search.term)
            .hint_text("In requests and responses")
            .desired_width(180.0),
    );
    ui.checkbox(&mut search.regex, "Regex");
    ui.checkbox(&mut search.case_sensitive, "Case sensitive");
    ui.checkbox(&mut search.negative, "Negative search");
    if search.regex && crate::message_search::term(&search.term, true, false).is_none() {
        ui.label(RichText::new("Invalid regex").color(theme::issue_colour("high")));
    }
}

/// What the site map's filter hides, in the words of Burp's filter strip:
/// "Showing all items", or the parts joined with "; ".
pub(crate) fn site_filter_summary(r: &webprobe_core::project::SiteFilterRules) -> String {
    let mut parts: Vec<String> = Vec::new();
    if r.only_parameterized {
        parts.push("showing only parameterized requests".into());
    }
    if r.hide_not_found {
        parts.push("hiding not found items".into());
    }
    let mime: Vec<&str> = [
        (r.show_html, "HTML"),
        (r.show_script, "script"),
        (r.show_xml, "XML"),
        (r.show_css, "CSS"),
        (r.show_other_text, "other text"),
        (r.show_images, "image"),
        (r.show_flash, "Flash"),
        (r.show_other_binary, "general binary"),
    ]
    .iter()
    .filter(|(shown, _)| !shown)
    .map(|(_, name)| *name)
    .collect();
    if !mime.is_empty() {
        parts.push(format!("hiding {} content", join_and(&mime)));
    }
    let status: Vec<&str> = ["2xx", "3xx", "4xx", "5xx"]
        .iter()
        .zip(r.show_status)
        .filter(|(_, shown)| !shown)
        .map(|(name, _)| *name)
        .collect();
    if !status.is_empty() {
        parts.push(format!("hiding {} responses", join_and(&status)));
    }
    parts.extend(r.by_method.summary());
    if r.search.is_on() {
        parts.push(if r.search.negative {
            "showing only items without the search term".into()
        } else {
            "showing only items with the search term".into()
        });
    }
    if r.show_specific {
        parts.push("showing only specific extensions".into());
    }
    if r.hide_specific && !r.hide_items.trim().is_empty() {
        parts.push("hiding specific extensions".into());
    }
    if r.only_commented {
        parts.push("showing only commented items".into());
    }
    if r.only_highlighted {
        parts.push("showing only highlighted items".into());
    }
    if r.hide_empty_folders {
        parts.push("hiding empty folders".into());
    }
    if parts.is_empty() {
        return "Showing all items".to_string();
    }
    let mut text = parts.join("; ");
    if let Some(first) = text.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    text
}

/// "a", "a and b", "a, b and c".
fn join_and(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [one] => (*one).to_string(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

#[cfg(test)]
mod site_filter_summary_tests {
    use super::site_filter_summary;
    use webprobe_core::project::SiteFilterRules;

    #[test]
    fn the_strip_says_what_the_site_map_filter_hides() {
        let mut all = SiteFilterRules::show_all();
        all.hide_empty_folders = false;
        assert_eq!(site_filter_summary(&all), "Showing all items");
        let mut r = all.clone();
        r.hide_not_found = true;
        r.show_css = false;
        r.show_images = false;
        r.show_other_binary = false;
        r.show_status[2] = false;
        r.hide_empty_folders = true;
        assert_eq!(
            site_filter_summary(&r),
            "Hiding not found items; hiding CSS, image and general binary content; hiding 4xx responses; hiding empty folders"
        );
        // The defaults hide something, and the strip says so.
        assert_ne!(
            site_filter_summary(&SiteFilterRules::default()),
            "Showing all items"
        );
    }
}

#[cfg(test)]
mod summary_tests {
    use super::*;

    #[test]
    fn a_task_log_line_reads_as_a_sentence() {
        for (line, shown) in [
            (
                "scan.issues.merged: Scanner reported new issues new=5 consolidated=0",
                "Scanner reported new issues (new 5, consolidated 0)",
            ),
            ("scan.failed: Scan failed", "Scan failed"),
            // Not one of ours: a host, an address, plain words.
            (
                "Proxied GET a.test/x?q=1 -> 200",
                "Proxied GET a.test/x?q=1 -> 200",
            ),
            ("a.test:443: refused by=peer", "a.test:443: refused by=peer"),
        ] {
            assert_eq!(task_log_line(line), shown);
        }
    }

    /// A row of the Summary opens the Issues tab on that issue, and a long
    /// name does not push the cards beside it out of the window.
    #[test]
    fn a_summary_row_opens_its_issue_and_the_cards_fit() {
        let mut app = App::new(net::Shared::in_memory());
        app.tab = super::super::Tab::Dashboard;
        app.dash.task = crate::dash_view::DashCard::Audit;
        app.dash.sub = 0;
        let mk = |id: u64, sev: &str, name: &str| crate::scan::ScanIssue {
            id,
            name: name.into(),
            host: "x.test".into(),
            path: format!("/{id}"),
            sev: sev.into(),
            ..Default::default()
        };
        app.shared.history.push(net::HistEntry {
            id: 1,
            host: "x.test".into(),
            port: 8080,
            ..Default::default()
        });
        app.shared.issues.lock().extend([
            mk(1, "low", "Second row"),
            mk(2, "high", &"A finding with a long name ".repeat(8)),
        ]);
        let ctx = egui::Context::default();
        let frame = |app: &mut App, events: Vec<egui::Event>| {
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1440.0, 900.0),
                )),
                events,
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| dashboard(app, ui));
            let texts: Vec<(String, egui::Rect)> = out
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::epaint::Shape::Text(t) => Some((
                        t.galley.text().to_string(),
                        t.galley.rect.translate(t.pos.to_vec2()),
                    )),
                    _ => None,
                })
                .collect();
            out.drop_without_applying_deltas();
            texts
        };
        frame(&mut app, vec![]);
        let texts = frame(&mut app, vec![]);
        let at = |label: &str| {
            texts
                .iter()
                .find(|(t, _)| t == label)
                .map(|(_, r)| *r)
                .unwrap_or_else(|| panic!("{label} shows"))
        };
        assert!(at("View configuration").right() < 1440.0);
        // The site, with its protocol and port.
        assert!(at("http://x.test:8080").right() < 1440.0);
        let pos = at("Second row").center();
        let button = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        frame(&mut app, vec![egui::Event::PointerMoved(pos)]);
        frame(&mut app, vec![button(true)]);
        frame(&mut app, vec![button(false)]);
        assert_eq!((app.dash.sub, app.dash.scan_sel), (2, Some(1)));
    }
}
