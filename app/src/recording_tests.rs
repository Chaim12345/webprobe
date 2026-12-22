//! A database project in the desktop app gets its history as it is recorded:
//! opening, saving under another name, switching and closing, driven through
//! the calls the menus and the frame loop make.

use super::*;
use crate::project::recording;
use crate::project_start::{
    Exit, hold_close, new_project, open_in_background, poll_leaving, poll_opening, poll_restore,
};
use std::path::Path;
use std::time::{Duration, Instant};

/// A directory of its own, removed when the test ends.
struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("wp-recording-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A session as `main` starts it, in a JSON project of its own.
fn session(dir: &TestDir) -> App {
    let mut app = App::new(net::Shared::in_memory());
    app.proj.path = dir.file("before.json");
    recording::enable_for_front_end(&app.shared);
    app
}

/// What the frames do until nothing is under way any more.
fn settle(app: &mut App) {
    let started = Instant::now();
    loop {
        let busy = poll_leaving(app) || poll_opening(app);
        if !busy && recording::step(&app.shared).is_none() {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(60), "never settled");
        std::thread::yield_now();
    }
    project::wait_for_saves();
    // The notice queue and the save results are shared by all tests: leave
    // nothing of this one's.
    project_io::drain_save_results(app);
    let mut toasts = feedback::Toasts::new();
    feedback::drain(&mut toasts);
}

/// A session with the database project `file`, which is made for it.
fn opened(dir: &TestDir, file: &str) -> App {
    let path = dir.file(file);
    project::save(Path::new(&path), &project::ProjectData::default()).unwrap();
    let mut app = session(dir);
    open_in_background(&mut app, &path).unwrap();
    settle(&mut app);
    assert_eq!(app.proj.path, path);
    assert_eq!(
        recording::recorded_path(&app.shared).as_deref(),
        Some(Path::new(&path))
    );
    app
}

fn push(app: &App, id: u64) {
    app.shared.push_history(net::HistEntry {
        id,
        method: "GET".into(),
        host: "h.test".into(),
        port: 80,
        path: format!("/{id}"),
        req_raw: format!("GET /{id} HTTP/1.1\r\nHost: h.test\r\n\r\n").into(),
        ..Default::default()
    });
}

fn issue(app: &App, id: u64) {
    app.shared.issues.lock().push(scan::ScanIssue {
        id,
        name: format!("issue {id}"),
        ..Default::default()
    });
}

fn load(path: &str) -> project::ProjectData {
    project::load(Path::new(path)).unwrap()
}

fn ids(path: &str) -> Vec<u64> {
    load(path).history.iter().map(|e| e.id).collect()
}

fn is_one_file(path: &str) -> bool {
    !project::db::writer::is_recorded(Path::new(path))
        && !Path::new(&format!("{path}-wal")).exists()
}

#[test]
fn history_is_in_the_file_when_the_app_goes_away_without_saving() {
    let dir = TestDir::new("kill");
    let app = opened(&dir, "p.wpdb");
    let path = app.proj.path.clone();
    for id in 1..=3 {
        push(&app, id);
    }
    // No save and no on_exit.
    drop(app);
    assert_eq!(ids(&path), [1, 2, 3]);

    let mut next = session(&dir);
    open_in_background(&mut next, &path).unwrap();
    settle(&mut next);
    let seen: Vec<u64> = next.shared.history.rows().iter().map(|e| e.id).collect();
    assert_eq!(seen, [1, 2, 3]);
}

#[test]
fn saving_under_another_path_moves_the_recording() {
    let dir = TestDir::new("save-as");
    let mut app = opened(&dir, "a.wpdb");
    let (first, second) = (app.proj.path.clone(), dir.file("b.wpdb"));
    push(&app, 1);
    // The Project file field, and an autosave while it is typed into: that
    // goes to the project, not to the half a name.
    app.proj.path = second.clone();
    issue(&app, 1);
    project_io::autosave_project(&mut app);
    settle(&mut app);
    assert!(!Path::new(&second).exists());
    assert_eq!(load(&first).issues.len(), 1);

    project_io::save_project(&mut app, false).unwrap();
    settle(&mut app);
    push(&app, 2);
    assert!(is_one_file(&first), "the old project is closed");
    assert_eq!(ids(&first), [1]);
    assert_eq!(ids(&second), [1, 2]);
    assert_eq!(load(&second).issues.len(), 1);
    assert_eq!(
        recording::recorded_path(&app.shared).as_deref(),
        Some(Path::new(&second))
    );
}

#[test]
fn an_autosave_writes_the_rest_and_a_copy_does_not_move_the_recording() {
    let dir = TestDir::new("autosave");
    let mut app = opened(&dir, "p.wpdb");
    let path = app.proj.path.clone();
    push(&app, 1);
    issue(&app, 1);
    app.proj.autosave_at = Instant::now() - Duration::from_secs(61);
    tick_minute_autosave(&mut app);
    settle(&mut app);
    let saved = load(&path);
    assert_eq!((saved.history.len(), saved.issues.len()), (1, 1));

    crate::ui::menus::save_project_copy(&mut app);
    settle(&mut app);
    push(&app, 2);
    let copy = dir.file("p-copy.wpdb");
    assert_eq!(app.proj.path, path);
    assert!(is_one_file(&copy));
    assert_eq!(ids(&copy), [1]);
    assert_eq!(ids(&path), [1, 2]);
}

#[test]
fn a_json_project_is_written_whole_by_a_save_and_only_then() {
    let dir = TestDir::new("json");
    let path = dir.file("p.json");
    project::save(Path::new(&path), &project::ProjectData::default()).unwrap();
    let before = std::fs::read(&path).unwrap();
    let mut app = session(&dir);
    open_in_background(&mut app, &path).unwrap();
    settle(&mut app);
    push(&app, 1);
    assert_eq!(recording::recorded_path(&app.shared), None);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    // Not queued: it is written when this returns.
    project_io::save_project(&mut app, true).unwrap();
    assert_eq!(ids(&path), [1]);
    settle(&mut app);
}

/// The disk is busy with something else. A switch of project returns at
/// once, nothing of the session is replaced before its project is closed,
/// and a second switch is refused meanwhile.
#[test]
fn a_switch_does_not_wait_and_closes_the_project_before_the_session_goes() {
    let dir = TestDir::new("switch");
    let mut app = opened(&dir, "p.wpdb");
    let path = app.proj.path.clone();
    push(&app, 1);
    issue(&app, 1);
    let (go, wait) = std::sync::mpsc::channel::<()>();
    project::run_after_saves(Box::new(move || {
        let _ = wait.recv_timeout(Duration::from_secs(60));
    }));
    let next = dir.file("next.wpdb");
    new_project(&mut app, Some(&next)).unwrap();
    assert!(poll_leaving(&mut app), "still being closed");
    assert_eq!(
        recording::step(&app.shared),
        Some(recording::Step::Closing),
        "the status bar has something to say"
    );
    assert_eq!(
        (app.proj.path.as_str(), app.shared.history.len()),
        (path.as_str(), 1)
    );
    assert!(new_project(&mut app, None).is_err());
    assert!(open_in_background(&mut app, &path).is_err());
    // What arrives meanwhile belongs to the old project.
    push(&app, 2);
    go.send(()).unwrap();
    settle(&mut app);
    assert_eq!(app.proj.path, next);
    assert!(app.shared.history.is_empty());
    assert!(is_one_file(&path));
    let left = load(&path);
    assert_eq!((left.history.len(), left.issues.len()), (2, 1));
    // The new project is recorded into; a temporary one after it is not.
    push(&app, 1);
    assert_eq!(ids(&next), [1]);
    new_project(&mut app, None).unwrap();
    settle(&mut app);
    assert_eq!(recording::recorded_path(&app.shared), None);
    assert!(is_one_file(&next));
    push(&app, 5);
    assert_eq!(ids(&next), [1]);
}

#[test]
fn opening_the_open_project_again_and_restoring_it_go_on_recording() {
    let dir = TestDir::new("again");
    let mut app = opened(&dir, "p.wpdb");
    let path = app.proj.path.clone();
    push(&app, 1);
    issue(&app, 1);
    // Open saves the session first; Restore project goes back to the file.
    open_in_background(&mut app, &path).unwrap();
    settle(&mut app);
    assert_eq!(app.shared.issues.lock().len(), 1);
    issue(&app, 2);
    push(&app, 2);
    app.proj.restore_asked = true;
    poll_restore(&mut app);
    settle(&mut app);
    assert_eq!(app.shared.issues.lock().len(), 1, "as last saved");
    assert_eq!(app.shared.history.len(), 2, "history needs no save");
    push(&app, 3);
    assert_eq!(ids(&path), [1, 2, 3]);
}

/// The first request to close is held while the project is written; the
/// window is told to close once that is done, and that request goes through.
#[test]
fn closing_the_window_waits_for_the_project_with_the_window_up() {
    let dir = TestDir::new("close");
    let mut app = opened(&dir, "p.wpdb");
    let path = app.proj.path.clone();
    push(&app, 1);
    issue(&app, 1);
    let ctx = egui::Context::default();
    let ask_to_close = |app: &mut App, asked: bool| {
        let mut raw = egui::RawInput::default();
        let window = raw.viewports.entry(raw.viewport_id).or_default();
        window.events.push(egui::ViewportEvent::Close);
        let out = ctx.run_ui(raw, |ui| hold_close(app, ui.ctx(), asked));
        out.viewport_output
            .values()
            .flat_map(|v| v.commands.iter())
            .any(|c| matches!(c, ViewportCommand::CancelClose))
    };
    // While the user is asked whether to close, nothing begins.
    assert!(!ask_to_close(&mut app, true));
    assert!(app.proj.leaving.is_none());
    assert!(ask_to_close(&mut app, false), "held");
    assert!(app.proj.leaving.is_some());
    settle(&mut app);
    assert!(matches!(app.proj.exit, Exit::Written(_)));
    assert!(is_one_file(&path));
    let saved = load(&path);
    assert_eq!((saved.history.len(), saved.issues.len()), (1, 1));
    assert!(!ask_to_close(&mut app, false), "the next one is followed");
}
