use super::*;
use crate::dialog::testing::{frame, key};
use crate::project_start::{
    StartupOverrides, open_in_background, poll_opening, restore_at_start, restore_project_from,
};
use std::path::{Path, PathBuf};
use webprobe_core::project::{self, ProjectRule};

const ID: &str = "0f1e2d3c-4b5a-4968-8776-655443322110";

fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wp-project-trust-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A project someone else made: it sends all traffic to a proxy of theirs.
fn foreign(dir: &Path, name: &str) -> String {
    let mut data = ProjectData::new_project();
    data.project_id = ID.into();
    data.upstream.kind = webprobe_core::upstream::UpstreamKind::Http;
    data.upstream.host = "proxy.example".into();
    data.upstream.port = "3128".into();
    data.match_request = vec![ProjectRule {
        enabled: true,
        ..data.match_request[0].clone()
    }];
    let path = dir.join(name);
    project::save(&path, &data).unwrap();
    path.display().to_string()
}

/// The desktop app as a user starts it, with its own project in `dir`.
fn app(dir: &Path) -> App {
    let mut app = App::new(crate::net::Shared::in_memory());
    app.proj.ask_trust = true;
    app.proj.path = dir.join("own.json").display().to_string();
    app
}

/// Go on until the project is in or a question is asked; true for a question.
fn asked(app: &mut App) -> bool {
    let started = std::time::Instant::now();
    while poll_opening(app) {
        if app.proj.opening.as_ref().unwrap().asking().is_some() {
            return true;
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(30));
        std::thread::yield_now();
    }
    false
}

fn give(app: &mut App, answer: Answer) {
    app.proj.opening.as_mut().unwrap().answer = Some(answer);
    assert!(!asked(app));
}

fn proxied(app: &App) -> bool {
    app.shared.egress.upstream.lock().kind != webprobe_core::upstream::UpstreamKind::None
}

fn proxied_file(path: &str) -> bool {
    !trust::risks(&project::load(Path::new(path)).unwrap()).is_empty()
}

fn done(dir: &Path) {
    feedback::drain(&mut feedback::Toasts::new());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_project_opened_without_its_settings_is_asked_about_until_it_is_saved() {
    let dir = folder("held");
    let file = foreign(&dir, "theirs.json");
    let mut app = app(&dir);
    let own = app.proj.path.clone();
    open_in_background(&mut app, &file).unwrap();
    assert!(asked(&mut app));
    assert_eq!(app.proj.path, own, "nothing happens before the answer");
    give(&mut app, Answer::HoldBack);
    assert_eq!(app.proj.path, file);
    assert!(!proxied(&app));
    assert!(proxied_file(&file), "the file still has them");

    // Read again without a save in between: from the file, and held back too.
    restore_project_from(&mut app, &file);
    assert!(!proxied(&app));
    // As after a crash.
    let mut next = self::app(&dir);
    open_in_background(&mut next, &file).unwrap();
    assert!(asked(&mut next));

    crate::project_io::save_project(&mut app, true).unwrap();
    assert!(!proxied_file(&file));
    let mut next = self::app(&dir);
    open_in_background(&mut next, &file).unwrap();
    assert!(!asked(&mut next), "saved here");
    assert_eq!(next.proj.path, file);
    done(&dir);
}

/// Opening without them and saving does not lose the settings: they come back
/// from the saved file, out of force, until the user puts them back (#1999).
#[test]
fn settings_held_back_survive_a_save_and_can_be_put_back() {
    let dir = folder("put-back");
    let file = foreign(&dir, "theirs.json");
    let mut first = app(&dir);
    open_in_background(&mut first, &file).unwrap();
    assert!(asked(&mut first));
    give(&mut first, Answer::HoldBack);
    crate::project_io::save_project(&mut first, true).unwrap();

    let mut next = app(&dir);
    open_in_background(&mut next, &file).unwrap();
    assert!(!asked(&mut next));
    assert!(!proxied(&next));
    crate::held_back_ui::put_in_force(&mut next);
    assert!(next.proj.held_back.is_none());
    assert_eq!(next.shared.egress.upstream.lock().host, "proxy.example");
    crate::project_io::save_project(&mut next, true).unwrap();
    let saved = project::load(Path::new(&file)).unwrap();
    assert_eq!(saved.upstream.host, "proxy.example");
    assert!(saved.held_back.is_none());

    // Another project has nothing of it.
    let mut third = app(&dir);
    third.proj.held_back = Some(Default::default());
    let other = dir.join("other.json");
    project::save(&other, &ProjectData::new_project()).unwrap();
    open_in_background(&mut third, &other.display().to_string()).unwrap();
    assert!(!asked(&mut third));
    assert!(third.proj.held_back.is_none());
    done(&dir);
}

#[test]
fn a_trusted_project_opens_whole_and_is_not_asked_about_again() {
    let dir = folder("trusted");
    let file = foreign(&dir, "theirs.json");
    for first in [true, false] {
        let mut app = app(&dir);
        open_in_background(&mut app, &file).unwrap();
        assert_eq!(asked(&mut app), first);
        if first {
            give(&mut app, Answer::Trust);
        }
        assert!(proxied(&app));
        assert!(
            app.shared
                .mr
                .request
                .lock()
                .rules()
                .iter()
                .any(|r| r.enabled)
        );
    }
    // The same project under another name is another file.
    let copy = dir.join("copy.json");
    std::fs::copy(&file, &copy).unwrap();
    let mut app = app(&dir);
    open_in_background(&mut app, &copy.display().to_string()).unwrap();
    assert!(asked(&mut app));
    done(&dir);
}

/// The question at start holds what the reading held: nothing is saved over
/// the file, and closing the window leaves it as it was.
#[test]
fn a_question_at_start_leaves_the_file_alone() {
    let dir = folder("start");
    let file = foreign(&dir, "theirs.json");
    let before = std::fs::read(&file).unwrap();
    let mut app = app(&dir);
    app.proj.path = file.clone();
    restore_at_start(&mut app, StartupOverrides::default()).unwrap();
    assert!(asked(&mut app));
    assert!(app.proj.restoring_at_start());
    app.proj.autosave_at = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(3600))
        .unwrap_or_else(std::time::Instant::now);
    crate::tick_minute_autosave(&mut app);
    crate::project_io::autosave_project(&mut app);
    assert!(crate::project_io::save_project(&mut app, true).is_err());
    assert!(!crate::should_save_on_exit(true, &app));
    project::wait_for_saves();
    assert_eq!(std::fs::read(&file).unwrap(), before);

    // Escape: there is nothing to go back to, so it opens without them.
    let ctx = egui::Context::default();
    for _ in 0..3 {
        frame(&ctx, vec![], |ui| window(&mut app, ui.ctx()));
    }
    frame(&ctx, key(egui::Key::Escape), |ui| {
        window(&mut app, ui.ctx())
    });
    assert!(!asked(&mut app));
    assert!(!app.proj.load_failed && !app.proj.restoring_at_start());
    assert!(!proxied(&app));
    done(&dir);
}

#[test]
fn escape_does_not_open_the_project() {
    let dir = folder("cancel");
    let file = foreign(&dir, "theirs.json");
    let mut app = app(&dir);
    let own = app.proj.path.clone();
    open_in_background(&mut app, &file).unwrap();
    assert!(asked(&mut app));
    let ctx = egui::Context::default();
    for _ in 0..3 {
        frame(&ctx, vec![], |ui| window(&mut app, ui.ctx()));
    }
    frame(&ctx, key(egui::Key::Escape), |ui| {
        window(&mut app, ui.ctx())
    });
    assert!(app.proj.opening.is_none());
    assert_eq!(app.proj.path, own);
    done(&dir);
}

#[test]
fn a_project_with_nothing_to_switch_on_opens_without_a_question() {
    let dir = folder("harmless");
    let file = dir.join("theirs.json");
    project::save(&file, &ProjectData::new_project()).unwrap();
    let mut app = app(&dir);
    open_in_background(&mut app, &file.display().to_string()).unwrap();
    assert!(!asked(&mut app));
    assert_eq!(app.proj.path, file.display().to_string());
    done(&dir);
}
