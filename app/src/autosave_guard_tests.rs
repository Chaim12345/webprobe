//! The minute autosave and every other background save must never write over
//! a project file that failed to load, while explicit saves still land.

use super::*;

fn broken_project(dir: &std::path::Path) -> std::path::PathBuf {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    let broken = dir.join("broken.json");
    std::fs::write(&broken, "not a project").unwrap();
    broken
}

fn load_failed_app(broken: &std::path::Path) -> App {
    let mut app = App::new(net::Shared::in_memory());
    app.proj.path = broken.display().to_string();
    project_io::restore_project(&mut app, true);
    assert!(app.proj.load_failed, "{}", app.proj.status);
    app
}

/// One history entry: moves the autosave signature and, once saved, is
/// visible in the file as its request path.
fn push_history(app: &mut App) {
    app.shared.history.push(net::HistEntry {
        id: 1,
        method: "GET".into(),
        host: "h".into(),
        port: 80,
        path: "/edit".into(),
        req_raw: b"GET /edit HTTP/1.1\r\nHost: h\r\n\r\n".to_vec().into(),
        ..Default::default()
    });
}

/// The notice queue is process-global: take the toasts a save raises so the
/// feedback tests see the queue exactly as they left it.
fn clear_notices() {
    let mut t = crate::feedback::Toasts::new();
    crate::feedback::drain(&mut t);
}

/// #1838: what an open could not read goes through the desktop's own lists of
/// what a project has, both ways, so an autosave does not lose it.
#[test]
fn what_could_not_be_read_stays_in_the_file_across_autosaves() {
    use webprobe_core::project::{self, ProjectData, kept::Kept};
    let name = format!("wp-ag-kept-{:08x}", rand::random::<u32>());
    let dir = std::env::temp_dir().join(name);
    std::fs::create_dir_all(&dir).unwrap();
    for file in ["p.wpdb", "p.json"] {
        let path = dir.join(file);
        let kept = vec![Kept {
            id: 5,
            source: "history".into(),
            key: "3".into(),
            item: Some(3),
            reason: "cut off".into(),
            found: 1,
            codec: None,
            raw_len: None,
            data: Some(b"{\x00\xff".to_vec().into()),
        }];
        let data = ProjectData {
            kept: kept.clone(),
            ..Default::default()
        };
        project::save(&path, &data).unwrap();
        let mut app = App::new(net::Shared::in_memory());
        app.proj.path = path.display().to_string();
        project_io::restore_project(&mut app, true);
        for _ in 0..2 {
            push_history(&mut app);
            project_io::autosave_project(&mut app);
            project::wait_for_saves();
        }
        let back = project::load(&path).unwrap();
        assert_eq!(back.kept, kept, "{file}");
        assert!(!back.history.is_empty(), "{file}: it was saved");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// #1838: red while the copy counted as saved because a file was there. The
/// older copy cannot be saved over: it is no database.
#[test]
fn a_failed_save_copy_is_not_reported_as_saved_when_an_older_copy_is_there() {
    let name = format!("wp-ag-copy-{:08x}", rand::random::<u32>());
    let dir = std::env::temp_dir().join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let copy = dir.join("site-copy.wpdb");
    std::fs::write(&copy, "an older file").unwrap();
    let mut app = App::new(net::Shared::in_memory());
    app.proj.path = dir.join("site.wpdb").display().to_string();
    clear_notices();
    crate::ui::menus::save_project_copy(&mut app);
    let status = app.proj.status.clone();
    // Other tests raise notices too: only those about this copy count.
    let about: Vec<_> = crate::notice::take_queued()
        .into_iter()
        .filter(|(_, text)| text.contains(&copy.display().to_string()))
        .collect();
    let left = std::fs::read_to_string(&copy).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(left, "an older file");
    assert!(status.starts_with("save failed"), "{status}");
    assert!(
        (about.iter()).all(|(level, _)| *level != crate::notice::Level::Success),
        "{about:?}"
    );
}

/// Red without the background guard in save_project_with: the autosave
/// writes the live session over the unreadable file.
#[test]
fn autosave_after_a_failed_load_leaves_the_file_untouched() {
    let dir = std::env::temp_dir().join(format!("wp-ag-autosave-{}", std::process::id()));
    let broken = broken_project(&dir);
    let mut app = load_failed_app(&broken);
    push_history(&mut app);
    project_io::autosave_project(&mut app);
    webprobe_core::project::wait_for_saves();
    assert_eq!(
        std::fs::read_to_string(&broken).unwrap(),
        "not a project",
        "the unreadable file keeps its bytes"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Red without the load_failed gate on the minute tick: the tick consumes
/// the timer and latches the signature, so the change made during the failed
/// load never autosaves once the flag clears.
#[test]
fn the_minute_tick_neither_saves_nor_latches_during_a_failed_load() {
    let dir = std::env::temp_dir().join(format!("wp-ag-tick-{}", std::process::id()));
    let broken = broken_project(&dir);
    let mut app = load_failed_app(&broken);
    push_history(&mut app);
    let sig0 = app.proj.autosave_sig;
    app.proj.autosave_at = std::time::Instant::now() - std::time::Duration::from_secs(61);
    let at0 = app.proj.autosave_at;
    tick_minute_autosave(&mut app);
    webprobe_core::project::wait_for_saves();
    assert_eq!(
        std::fs::read_to_string(&broken).unwrap(),
        "not a project",
        "the unreadable file keeps its bytes"
    );
    assert_eq!(app.proj.autosave_sig, sig0, "the change stays un-latched");
    assert_eq!(
        app.proj.autosave_at, at0,
        "the minute timer is not consumed"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The guard keys on background, so the user's own writes still land while
/// the flag is set: explicit Save, Save copy, and the first save of a new
/// project with a path.
#[test]
fn explicit_saves_still_write_during_a_failed_load() {
    let dir = std::env::temp_dir().join(format!("wp-ag-explicit-{}", std::process::id()));
    let broken = broken_project(&dir);
    let mut app = load_failed_app(&broken);
    push_history(&mut app);

    // Project > Save.
    project_io::save_project(&mut app, false).unwrap();
    clear_notices();
    let saved = std::fs::read_to_string(&broken).unwrap();
    assert!(saved.contains("/edit"), "explicit Save writes the session");

    // Project > Save copy.
    std::fs::write(&broken, "not a project").unwrap();
    app.proj.load_failed = true;
    crate::ui::menus::save_project_copy(&mut app);
    clear_notices();
    let copy = dir.join("broken-copy.json");
    let copied = std::fs::read_to_string(&copy).unwrap();
    assert!(copied.contains("/edit"), "Save copy writes its own target");
    assert_eq!(
        std::fs::read_to_string(&broken).unwrap(),
        "not a project",
        "Save copy leaves the original alone"
    );

    // New project with a path: its first save writes the new file even
    // though the session being left is a failed load (which save_current
    // correctly skips).
    std::fs::write(&broken, "not a project").unwrap();
    app.proj.load_failed = true;
    let new_path = dir.join("new.json");
    crate::project_start::new_project(&mut app, Some(&new_path.display().to_string())).unwrap();
    clear_notices();
    assert!(
        webprobe_core::project::load(std::path::Path::new(&new_path)).is_ok(),
        "the new project file was written"
    );
    assert!(!app.proj.load_failed, "the switch clears the flag");
    assert_eq!(
        std::fs::read_to_string(&broken).unwrap(),
        "not a project",
        "the failed-load file was not saved over"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Red without the tick gate: an ungated tick latches the edit made during
/// the failed load, so the post-restore edit repeats the latched signature
/// and no autosave ever writes it. With the gate the timer is still due
/// after the restore and the edit lands.
#[test]
fn autosave_resumes_after_a_successful_restore() {
    let dir = std::env::temp_dir().join(format!("wp-ag-resume-{}", std::process::id()));
    let broken = broken_project(&dir);
    let mut app = load_failed_app(&broken);
    push_history(&mut app);
    app.proj.autosave_at = std::time::Instant::now() - std::time::Duration::from_secs(61);
    tick_minute_autosave(&mut app);

    // The file is repaired externally: a valid project appears at the path.
    let good = dir.join("good.json");
    let mut clean = App::new(net::Shared::in_memory());
    clean.proj.path = good.display().to_string();
    project_io::save_project(&mut clean, true).unwrap();
    let valid = std::fs::read_to_string(&good).unwrap();
    std::fs::write(&broken, &valid).unwrap();

    project_io::restore_project(&mut app, true);
    assert!(!app.proj.load_failed, "the repair loads");
    // restore_project applies the file over the session: the edit made
    // during the failed load is gone, replaced by the file's content.
    let (history, issues, repeater, _settings) = autosave_signature(&mut app);
    assert_eq!((history, issues, repeater), (0, 0, 0));

    // The timer was never consumed, so the next tick writes the new edit.
    push_history(&mut app);
    tick_minute_autosave(&mut app);
    webprobe_core::project::wait_for_saves();
    let saved = std::fs::read_to_string(&broken).unwrap();
    assert!(
        saved.contains("/edit"),
        "the post-restore edit autosaves: {saved}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// #941: WebSocket match and replace rules and their scope flag are edited
/// on Proxy > Match and replace, outside the Settings dialog; the minute
/// autosave has to see them.
#[test]
fn websocket_rules_change_the_autosave_signature() {
    let mut app = App::new(net::Shared::in_memory());
    let fresh = autosave_signature(&mut app);
    app.shared
        .ws
        .rules_in_scope_only
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let scoped = autosave_signature(&mut app);
    assert_ne!(scoped, fresh, "scope flag");
    *app.shared.ws.rules.lock() =
        webprobe_core::ws_rules::CompiledWsRules::new(vec![webprobe_core::ws_rules::WsRule {
            enabled: true,
            rule_type: "client_to_server".into(),
            string_match: "a".into(),
            string_replace: "b".into(),
            is_simple_match: true,
            comment: String::new(),
        }]);
    let ws_rules = autosave_signature(&mut app);
    assert_ne!(ws_rules, scoped, "rules");
    webprobe_core::net::set_mr_in_scope_only(&app.shared, true);
    let http_scoped = autosave_signature(&mut app);
    assert_ne!(http_scoped, ws_rules, "HTTP rules' scope flag");
    let mut rule = webprobe_core::rules::MrRule::new(webprobe_core::rules::MrScope::RequestHeader);
    rule.match_ = "a".into();
    *app.shared.mr.request.lock() =
        std::sync::Arc::new(webprobe_core::rules::CompiledMrRules::new(vec![rule]));
    assert_ne!(autosave_signature(&mut app), http_scoped, "HTTP rules");
}

/// A note or a highlight comes with no new traffic either.
#[test]
fn notes_and_highlights_change_the_autosave_signature() {
    use webprobe_core::intruder_run::{ResultRow, RunState};
    let mut app = App::new(net::Shared::in_memory());
    let run = RunState::restored(
        webprobe_core::intruder::Template::parse("GET /?p=§1§ HTTP/1.1\r\n\r\n").unwrap(),
        webprobe_core::intruder::AttackType::Sniper,
        ("h.test".into(), 80, false),
        Default::default(),
        vec![ResultRow {
            number: 1,
            ..Default::default()
        }],
    );
    app.intr.x.run = Some(run.clone());
    let mut seen = vec![autosave_signature(&mut app)];
    let mut changed = |app: &mut App| {
        let now = autosave_signature(app);
        let new = !seen.contains(&now);
        seen.push(now);
        new
    };
    assert!(!changed(&mut app), "nothing changed");
    app.shared.ws.annotate(4, |a| a.notes = "seen".into());
    assert!(changed(&mut app), "a WebSocket message's notes");
    app.shared.ws.annotate(4, |a| a.highlight = Some(2));
    assert!(changed(&mut app), "its highlight");
    run.annotate(1, |row| row.comment = "odd one".into());
    assert!(changed(&mut app), "an attack result's comment");
}

/// #704 item 7, #705 item 5: a settings change with no new traffic is a
/// change the minute autosave sees (scope, streaming responses, HTTP
/// options), and the same settings give the same signature.
#[test]
fn a_settings_change_alone_changes_the_autosave_signature() {
    let mut app = App::new(net::Shared::in_memory());
    let fresh = autosave_signature(&mut app);
    assert_eq!(
        autosave_signature(&mut app),
        fresh,
        "stable while nothing changes"
    );

    app.shared.streaming().lock().store = false;
    let streaming = autosave_signature(&mut app);
    assert_ne!(streaming, fresh, "streaming settings");

    app.shared.scope.lock().add_origin(true, "scope.test", 443);
    let scoped = autosave_signature(&mut app);
    assert_ne!(scoped, streaming, "target scope");

    let mut http = webprobe_core::scan_config::http_options(&app.shared);
    http.http2_enabled = !http.http2_enabled;
    webprobe_core::scan_config::apply_http_options(&app.shared, &http);
    assert_ne!(autosave_signature(&mut app), scoped, "HTTP options");

    // Only the settings part moved.
    let (h, i, r, _) = autosave_signature(&mut app);
    assert_eq!((h, i, r), (fresh.0, fresh.1, fresh.2));
}

/// #1771: what was recorded after the last save comes back after a crash,
/// for a project that was never saved too, and a save ends the log.
#[test]
fn traffic_since_the_last_save_survives_a_crash() {
    use webprobe_core::project::recovery_log;
    let dir = std::env::temp_dir().join(format!("wp-ag-crash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("p.wpdb");
    let mut app = App::new(net::Shared::in_memory());
    app.proj.path = path.display().to_string();
    project_io::keep_recovery_log(&mut app);
    push_history(&mut app);
    // As a killed process leaves it.
    recovery_log::stop(&app.shared);
    assert!(!path.exists() && recovery_log::exists(&path));

    let mut app = App::new(net::Shared::in_memory());
    app.proj.path = path.display().to_string();
    project_io::restore_project(&mut app, true);
    assert_eq!(app.shared.history.len(), 1, "{}", app.proj.status);
    project_io::keep_recovery_log(&mut app);
    app.shared.history.update(1, |e| e.note = Some("n".into()));
    project_io::autosave_project(&mut app);
    webprobe_core::project::wait_for_saves();
    recovery_log::stop(&app.shared);
    assert!(path.exists() && !recovery_log::exists(&path));
    let _ = std::fs::remove_dir_all(&dir);
    clear_notices();
}

/// #1865: a path being typed is nobody's file yet. Every save goes to the
/// session's own project and its recovery log stays, until Save takes the
/// new path.
#[test]
fn a_path_being_typed_is_not_written_to() {
    use webprobe_core::project::{load, recovery_log};
    let dir = std::env::temp_dir().join(format!("wp-ag-typed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (first, second) = (dir.join("a.json"), dir.join("b.json"));
    std::fs::write(&second, "another project").unwrap();
    let mut app = App::new(net::Shared::in_memory());
    app.proj.path = first.display().to_string();
    project_io::keep_recovery_log(&mut app);
    push_history(&mut app);
    let note = |app: &App, text: &str| {
        app.shared.history.update(1, |e| e.note = Some(text.into()));
    };
    let saved_note = || load(&first).unwrap().history.last().unwrap().note.clone();
    for typed in ["b", "b.js", "b.json"] {
        app.proj.path_draft = Some(dir.join(typed).display().to_string());

        // The minute's autosave, the save on exit and the one before Open.
        push_history(&mut app);
        note(&app, &format!("{typed} minute"));
        app.proj.autosave_at = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(61))
            .unwrap();
        tick_minute_autosave(&mut app);
        webprobe_core::project::wait_for_saves();
        assert_eq!(saved_note(), Some(format!("{typed} minute")));
        note(&app, &format!("{typed} exit"));
        assert!(should_save_on_exit(true, &app));
        project_io::save_project(&mut app, true).unwrap();
        assert_eq!(saved_note(), Some(format!("{typed} exit")));

        project_io::keep_recovery_log(&mut app);
        assert_eq!(
            recovery_log::project(&app.shared).as_deref(),
            Some(first.as_path()),
            "typed {typed}"
        );
    }
    assert!(!dir.join("b").exists() && !dir.join("b.js").exists());

    // Save asks before it replaces the other file, then moves there.
    let ctx = egui::Context::default();
    let path = second.display().to_string();
    project_start::save_project_at(&mut app, &ctx, &path);
    assert_eq!(std::fs::read(&second).unwrap(), b"another project");
    assert_eq!(app.proj.path, first.display().to_string());
    project_start::save_project_at(&mut app, &ctx, &path);
    assert_eq!(load(&second).unwrap().history.len(), 4);
    assert_eq!((&app.proj.path, &app.proj.path_draft), (&path, &None));
    project_io::keep_recovery_log(&mut app);
    assert_eq!(
        recovery_log::project(&app.shared).as_deref(),
        Some(second.as_path())
    );

    // The session's own file is saved without a question, and a save that
    // fails leaves the session where it is.
    note(&app, "own");
    project_start::save_project_at(&mut app, &ctx, &dir.join("./b.json").display().to_string());
    webprobe_core::project::wait_for_saves();
    assert_eq!(
        load(&second)
            .unwrap()
            .history
            .last()
            .unwrap()
            .note
            .as_deref(),
        Some("own")
    );
    let nowhere = second.join("c.json").display().to_string();
    project_start::save_project_at(&mut app, &ctx, &nowhere);
    assert_eq!(app.proj.path, path);
    recovery_log::stop(&app.shared);
    let _ = std::fs::remove_dir_all(&dir);
    clear_notices();
}

/// #1865: Restore with another path in the box saves the session to its own
/// file and then opens the other one, or changes nothing.
#[test]
fn restore_from_a_typed_path_keeps_the_session_it_leaves() {
    use webprobe_core::project::load;
    let dir = std::env::temp_dir().join(format!("wp-ag-typed-restore-{}", std::process::id()));
    let broken = broken_project(&dir);
    let (first, second) = (dir.join("a.json"), dir.join("b.json"));
    let blank = webprobe_core::project::ProjectData::new_project();
    webprobe_core::project::save(&second, &blank).unwrap();
    let mut app = App::new(net::Shared::in_memory());
    app.proj.path = first.display().to_string();
    push_history(&mut app);

    app.proj.path_draft = Some(broken.display().to_string());
    let restore = |app: &mut App, path: &std::path::Path| {
        project_start::restore_project_from(app, &path.display().to_string());
        crate::background_job::tests::wait_for(|| {
            (!project_start::poll_opening(app)).then_some(())
        });
    };
    restore(&mut app, &broken);
    assert_eq!(app.proj.path, first.display().to_string());
    assert!(!app.proj.load_failed && app.shared.history.len() == 1);
    assert!(!app.proj.status.starts_with("Opening"), "says why");

    restore(&mut app, &second);
    assert_eq!(app.proj.path, second.display().to_string());
    assert_eq!((app.shared.history.len(), &app.proj.path_draft), (0, &None));
    assert_eq!(load(&first).unwrap().history.len(), 1, "saved on leaving");
    let _ = std::fs::remove_dir_all(&dir);
    clear_notices();
}
