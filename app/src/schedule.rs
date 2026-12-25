//! Engagement tools > Schedule task (#1710): start a scan of a URL, pause
//! or resume task execution, or save the project at a set time, once or
//! at an interval.
//!
//! The schedule belongs to the running desktop session: it is checked on
//! the UI's own housekeeping pass (at least every ten seconds, also while
//! the window is hidden) and is not written to the project. A headless run
//! is scheduled from outside, with cron or a CI schedule.

use eframe::egui::{self, RichText};

use crate::dialog::WindowExt;
use crate::theme;

/// What a scheduled task does.
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    /// Crawl and audit from this URL with the current scan settings.
    Scan(String),
    PauseTasks,
    ResumeTasks,
    SaveProject,
}

impl Action {
    pub fn label(&self) -> String {
        match self {
            Action::Scan(url) => format!("Scan {url}"),
            Action::PauseTasks => "Pause task execution".to_string(),
            Action::ResumeTasks => "Resume task execution".to_string(),
            Action::SaveProject => "Save the project".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Scheduled {
    pub id: u64,
    pub action: Action,
    /// When it next runs, in seconds since the epoch.
    pub due: u64,
    /// Run again this many seconds after each run.
    pub repeat: Option<u64>,
    /// What the last run did.
    pub last: String,
}

/// The actions due at `now`, in due order. A repeating task moves to its
/// next time after `now` (missed runs are not made up); a one-off task is
/// removed.
pub fn take_due(list: &mut Vec<Scheduled>, now: u64) -> Vec<(u64, Action)> {
    let mut due: Vec<(u64, u64, Action)> = list
        .iter()
        .filter(|t| t.due <= now)
        .map(|t| (t.due, t.id, t.action.clone()))
        .collect();
    due.sort_by_key(|(at, id, _)| (*at, *id));
    list.retain_mut(|t| {
        if t.due > now {
            return true;
        }
        match t.repeat.filter(|r| *r > 0) {
            Some(every) => {
                t.due += ((now - t.due) / every + 1) * every;
                true
            }
            None => false,
        }
    });
    due.into_iter().map(|(_, id, a)| (id, a)).collect()
}

/// A start time as typed: `+30m`, `+2h`, `+1d` from `now`, or a UTC date
/// and time `2026-12-24 08:00`. An absolute time must not be in the past.
pub fn parse_when(text: &str, now: u64) -> Result<u64, String> {
    let t = text.trim();
    if let Some(rest) = t.strip_prefix('+') {
        return parse_span(rest).map(|s| now + s);
    }
    let at = parse_utc(t)
        .ok_or_else(|| "Enter a start such as +30m, +2h or 2026-12-24 08:00 (UTC).".to_string())?
        .unix_timestamp();
    let at = u64::try_from(at).map_err(|_| "That time is before 1970.".to_string())?;
    if at < now {
        return Err("That time has passed.".to_string());
    }
    Ok(at)
}

/// `YYYY-MM-DD HH:MM` as a UTC time.
fn parse_utc(text: &str) -> Option<time::OffsetDateTime> {
    let (date, clock) = text.split_once(' ')?;
    let mut d = date.split('-');
    let (y, m, day) = (d.next()?, d.next()?, d.next()?);
    let (h, min) = clock.trim().split_once(':')?;
    if d.next().is_some() || y.len() != 4 {
        return None;
    }
    let month = time::Month::try_from(m.parse::<u8>().ok()?).ok()?;
    let date = time::Date::from_calendar_date(y.parse().ok()?, month, day.parse().ok()?).ok()?;
    let clock = time::Time::from_hms(h.parse().ok()?, min.parse().ok()?, 0).ok()?;
    Some(time::PrimitiveDateTime::new(date, clock).assume_utc())
}

/// A length of time as typed: a whole number and `m`, `h` or `d`.
pub fn parse_span(text: &str) -> Result<u64, String> {
    let t = text.trim();
    let bad = || "Enter a number and m, h or d, such as 30m, 6h or 1d.".to_string();
    let unit = t.chars().last().ok_or_else(bad)?;
    let n: u64 = t[..t.len() - unit.len_utf8()]
        .trim()
        .parse()
        .map_err(|_| bad())?;
    let secs = match unit.to_ascii_lowercase() {
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        _ => return Err(bad()),
    };
    if n == 0 {
        return Err("The time must be more than zero.".to_string());
    }
    n.checked_mul(secs).ok_or_else(bad)
}

/// `2026-12-24 08:00 UTC`.
pub fn when_text(at: u64) -> String {
    i64::try_from(at)
        .ok()
        .and_then(|s| time::OffsetDateTime::from_unix_timestamp(s).ok())
        .map_or_else(
            || at.to_string(),
            |t| {
                format!(
                    "{:04}-{:02}-{:02} {:02}:{:02} UTC",
                    t.year(),
                    u8::from(t.month()),
                    t.day(),
                    t.hour(),
                    t.minute()
                )
            },
        )
}

/// "every 6 hours", from seconds.
pub fn every_text(secs: u64) -> String {
    let (n, unit) = if secs.is_multiple_of(86_400) {
        (secs / 86_400, "day")
    } else if secs.is_multiple_of(3600) {
        (secs / 3600, "hour")
    } else {
        (secs / 60, "minute")
    };
    if n == 1 {
        format!("every {unit}")
    } else {
        format!("every {n} {unit}s")
    }
}

/// The window's state and the schedule itself.
pub struct ScheduleUi {
    pub open: bool,
    pub tasks: Vec<Scheduled>,
    next_id: u64,
    kind: usize,
    url: String,
    when: String,
    repeat: bool,
    every: String,
    error: String,
}

impl Default for ScheduleUi {
    fn default() -> Self {
        ScheduleUi {
            open: false,
            tasks: Vec::new(),
            next_id: 1,
            kind: 0,
            url: String::new(),
            when: "+30m".to_string(),
            repeat: false,
            every: "1d".to_string(),
            error: String::new(),
        }
    }
}

const KINDS: [&str; 4] = [
    "Scan from a URL",
    "Pause task execution",
    "Resume task execution",
    "Save the project",
];

impl ScheduleUi {
    /// Open the window to schedule a scan of `url`.
    pub fn open_for(&mut self, url: &str) {
        self.open = true;
        self.kind = 0;
        self.url = url.to_string();
        self.error.clear();
    }

    /// Add the task the form describes. The error says what to fix.
    pub fn add(&mut self, now: u64) -> Result<u64, String> {
        let action = match self.kind {
            0 => {
                let url = self.url.trim();
                let host = url
                    .strip_prefix("http://")
                    .or_else(|| url.strip_prefix("https://"))
                    .map(|rest| rest.split(['/', '?', '#']).next().unwrap_or_default());
                if host.is_none_or(|h| h.is_empty() || h.contains(char::is_whitespace)) {
                    return Err("Enter the URL to scan, starting with http:// or https://.".into());
                }
                Action::Scan(url.to_string())
            }
            1 => Action::PauseTasks,
            2 => Action::ResumeTasks,
            _ => Action::SaveProject,
        };
        let due = parse_when(&self.when, now)?;
        let repeat = if self.repeat {
            Some(parse_span(&self.every)?)
        } else {
            None
        };
        let id = self.next_id;
        self.next_id += 1;
        self.tasks.push(Scheduled {
            id,
            action,
            due,
            repeat,
            last: String::new(),
        });
        Ok(id)
    }
}

/// Run what is due. Called on every housekeeping pass.
pub fn poll(app: &mut crate::App) {
    if app.eng.schedule.tasks.is_empty() {
        return;
    }
    let now = webprobe_core::util::now_secs();
    for (id, action) in take_due(&mut app.eng.schedule.tasks, now) {
        let done = run(app, &action);
        app.shared
            .log(&format!("Scheduled task: {}: {done}", action.label()));
        crate::feedback::toast(
            crate::feedback::Level::Info,
            format!("Scheduled task: {}: {done}", action.label()),
        );
        if let Some(t) = app.eng.schedule.tasks.iter_mut().find(|t| t.id == id) {
            t.last = format!("{} at {}", done, when_text(now));
        }
    }
}

fn run(app: &mut crate::App, action: &Action) -> String {
    match action {
        Action::Scan(url) => {
            let settings = webprobe_core::tasks::TaskScanSettings::current(&app.shared);
            let id = crate::tasks::enqueue_with(
                &app.shared,
                format!("Crawl and audit of {url}"),
                crate::tasks::TaskKind::CrawlAudit {
                    urls: vec![url.clone()],
                    audit_only: false,
                },
                settings,
            );
            crate::tasks::set_config_name(
                &app.shared,
                id,
                Some("Current scan settings".to_string()),
            );
            if webprobe_core::tasks::engine_paused(&app.shared) {
                format!("task {id} queued; task execution is paused")
            } else {
                format!("task {id} started")
            }
        }
        Action::PauseTasks => {
            webprobe_core::tasks::set_task_execution_paused(&app.shared, true);
            "paused".to_string()
        }
        Action::ResumeTasks => {
            webprobe_core::tasks::set_task_execution_paused(&app.shared, false);
            "resumed".to_string()
        }
        // As the autosave: nobody is there to decide that the session may
        // replace a file that could not be read (#1838).
        Action::SaveProject if app.proj.load_failed => {
            "not saved (the project file could not be opened, and a save would replace it)".into()
        }
        // Queued, so that the window goes on while a large project is written.
        Action::SaveProject => match crate::project_io::save_own_project(app, true) {
            Ok(()) => "save started".to_string(),
            Err(e) => format!("not saved ({e})"),
        },
    }
}

pub fn window(app: &mut crate::App, ctx: &egui::Context) {
    if !app.eng.schedule.open {
        return;
    }
    let mut open = true;
    let now = webprobe_core::util::now_secs();
    let s = &mut app.eng.schedule;
    crate::dialog::window("Schedule task")
        .default_pos(theme::window_pos(ctx))
        .default_width(560.0)
        .show_dialog(ctx, &mut open, |ui| {
            ui.label(
                RichText::new(format!(
                    "Runs while WebProbe is open; the schedule is not saved with the project. It is now {}.",
                    when_text(now)
                ))
                .size(12.0)
                .color(theme::ink_dim()),
            );
            egui::Grid::new("schedule_form")
                .num_columns(2)
                .spacing(egui::vec2(12.0, 6.0))
                .show(ui, |ui| {
                    ui.label("Task");
                    egui::ComboBox::from_id_salt("schedule_kind")
                        .selected_text(KINDS[s.kind.min(3)])
                        .width(220.0)
                        .show_ui(ui, |ui| {
                            for (i, k) in KINDS.iter().enumerate() {
                                ui.selectable_value(&mut s.kind, i, *k);
                            }
                        });
                    ui.end_row();
                    if s.kind == 0 {
                        ui.label("URL");
                        ui.add(
                            egui::TextEdit::singleline(&mut s.url)
                                .hint_text("https://example.com/")
                                .desired_width(380.0),
                        );
                        ui.end_row();
                    }
                    ui.label("Start");
                    ui.add(
                        egui::TextEdit::singleline(&mut s.when)
                            .hint_text("+30m, +2h or 2026-12-24 08:00 (UTC)")
                            .desired_width(220.0),
                    );
                    ui.end_row();
                    ui.label("Repeat");
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut s.repeat, "every");
                        ui.add_enabled(
                            s.repeat,
                            egui::TextEdit::singleline(&mut s.every)
                                .hint_text("30m, 6h or 1d")
                                .desired_width(80.0),
                        );
                    });
                    ui.end_row();
                });
            ui.horizontal(|ui| {
                if ui.button("Schedule").clicked() {
                    s.error = s.add(now).err().unwrap_or_default();
                }
                if !s.error.is_empty() {
                    ui.label(RichText::new(&s.error).color(theme::bad()));
                }
            });
            ui.separator();
            if s.tasks.is_empty() {
                ui.label(RichText::new("Nothing is scheduled.").color(theme::ink_faint()));
                return;
            }
            let mut remove = None;
            egui::Grid::new("schedule_list")
                .num_columns(4)
                .striped(crate::ui_prefs::striped())
                .spacing(egui::vec2(14.0, 4.0))
                .show(ui, |ui| {
                    for t in &s.tasks {
                        ui.label(t.action.label());
                        ui.label(match t.repeat {
                            Some(r) => format!("{}, {}", when_text(t.due), every_text(r)),
                            None => when_text(t.due),
                        });
                        ui.label(RichText::new(&t.last).color(theme::ink_faint()));
                        if ui.button("Remove").clicked() {
                            remove = Some(t.id);
                        }
                        ui.end_row();
                    }
                });
            if let Some(id) = remove {
                s.tasks.retain(|t| t.id != id);
            }
        });
    app.eng.schedule.open = open;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(id: u64, due: u64, repeat: Option<u64>) -> Scheduled {
        Scheduled {
            id,
            action: Action::PauseTasks,
            due,
            repeat,
            last: String::new(),
        }
    }

    /// #1838: red without the check in [`run`], which saved the session over
    /// the file.
    #[test]
    fn a_scheduled_save_leaves_a_project_that_failed_to_load_as_it_is() {
        let name = format!("wp-schedule-unread-{:08x}.json", rand::random::<u32>());
        let file = std::env::temp_dir().join(name);
        std::fs::write(&file, "not a project").unwrap();
        let mut app = crate::App::new(crate::net::Shared::in_memory());
        app.proj.path = file.display().to_string();
        crate::project_io::restore_project(&mut app, true);
        assert!(app.proj.load_failed, "{}", app.proj.status);
        let done = run(&mut app, &Action::SaveProject);
        let after = std::fs::read_to_string(&file).unwrap();
        app.proj.load_failed = false;
        let saved = run(&mut app, &Action::SaveProject);
        let reported_early = app.proj.status.starts_with("saved");
        webprobe_core::project::wait_for_saves();
        let written = webprobe_core::project::load(&file).is_ok();
        let _ = std::fs::remove_file(&file);
        assert_eq!(after, "not a project");
        assert!(done.starts_with("not saved"), "{done}");
        assert_eq!(saved, "save started", "any other project is saved");
        assert!(!reported_early, "the window does not wait for the write");
        assert!(written);
    }

    #[test]
    fn due_tasks_run_once_and_repeating_ones_move_past_now() {
        let mut list = vec![
            task(1, 100, None),
            task(2, 90, Some(60)),
            task(3, 500, None),
        ];
        let due = take_due(&mut list, 400);
        assert_eq!(due.iter().map(|d| d.0).collect::<Vec<_>>(), [2, 1]);
        // The one-off is gone; the repeat skipped its missed runs.
        assert_eq!(
            list.iter().map(|t| (t.id, t.due)).collect::<Vec<_>>(),
            [(2, 450), (3, 500)]
        );
        assert!(take_due(&mut list, 400).is_empty(), "nothing runs twice");
        // Exactly on time counts as due, and moves one interval on.
        assert_eq!(take_due(&mut list, 450).len(), 1);
        assert_eq!(list[0].due, 510);
    }

    #[test]
    fn start_times_are_relative_or_utc_and_not_in_the_past() {
        assert_eq!(parse_when("+30m", 1000), Ok(2800));
        assert_eq!(parse_when(" +2h ", 0), Ok(7200));
        assert_eq!(parse_when("1970-01-02 00:00", 0), Ok(86_400));
        assert!(parse_when("1970-01-01 00:00", 60).is_err(), "passed");
        assert!(parse_when("tomorrow", 0).is_err());
        assert!(parse_span("0m").is_err());
        assert!(parse_span("5").is_err());
        assert_eq!(parse_span("1d"), Ok(86_400));
        assert_eq!(when_text(86_400), "1970-01-02 00:00 UTC");
        assert_eq!(every_text(86_400), "every day");
        assert_eq!(every_text(21_600), "every 6 hours");
        assert_eq!(every_text(1800), "every 30 minutes");
    }

    #[test]
    fn the_form_refuses_a_scan_without_a_url_and_adds_a_valid_task() {
        let mut ui = ScheduleUi::default();
        assert!(ui.add(0).is_err(), "no URL");
        ui.url = "example.com".into();
        assert!(ui.add(0).is_err(), "no scheme");
        ui.open_for("https://example.com/app");
        ui.repeat = true;
        ui.every = "6h".into();
        let id = ui.add(1000).unwrap();
        assert_eq!(
            ui.tasks,
            [Scheduled {
                id,
                action: Action::Scan("https://example.com/app".into()),
                due: 2800,
                repeat: Some(21_600),
                last: String::new(),
            }]
        );
        ui.kind = 3;
        ui.when = "nonsense".into();
        assert!(ui.add(1000).is_err());
        assert_eq!(ui.tasks.len(), 1);
    }

    #[test]
    fn a_due_pause_and_resume_change_task_execution() {
        let mut app = crate::App::new(crate::net::Shared::in_memory());
        webprobe_core::tasks::set_task_execution_paused(&app.shared, false);
        app.eng.schedule.tasks = vec![
            Scheduled {
                id: 1,
                action: Action::PauseTasks,
                due: 0,
                repeat: None,
                last: String::new(),
            },
            Scheduled {
                id: 2,
                action: Action::Scan("https://example.invalid/".into()),
                due: 1,
                repeat: Some(86_400),
                last: String::new(),
            },
        ];
        poll(&mut app);
        assert!(webprobe_core::tasks::engine_paused(&app.shared));
        // The scan was queued behind the pause, and its schedule stays.
        assert_eq!(app.eng.schedule.tasks.len(), 1);
        assert!(
            app.eng.schedule.tasks[0].last.contains("queued"),
            "{:?}",
            app.eng.schedule.tasks[0].last
        );
        assert!(app.eng.schedule.tasks[0].due > webprobe_core::util::now_secs());
        assert_eq!(app.shared.tasks.lock().len(), 1);
    }
}
