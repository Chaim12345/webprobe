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
    let (history, issues, repeater, _settings) = autosave_signature(&app);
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
    let app = App::new(net::Shared::in_memory());
    let fresh = autosave_signature(&app);
    app.shared
        .ws
        .rules_in_scope_only
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let scoped = autosave_signature(&app);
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
    let ws_rules = autosave_signature(&app);
    assert_ne!(ws_rules, scoped, "rules");
    webprobe_core::net::set_mr_in_scope_only(&app.shared, true);
    let http_scoped = autosave_signature(&app);
    assert_ne!(http_scoped, ws_rules, "HTTP rules' scope flag");
    let mut rule = webprobe_core::rules::MrRule::new(webprobe_core::rules::MrScope::RequestHeader);
    rule.match_ = "a".into();
    *app.shared.mr.request.lock() =
        std::sync::Arc::new(webprobe_core::rules::CompiledMrRules::new(vec![rule]));
    assert_ne!(autosave_signature(&app), http_scoped, "HTTP rules");
}

/// #704 item 7, #705 item 5: a settings change with no new traffic is a
/// change the minute autosave sees (scope, streaming responses, HTTP
/// options), and the same settings give the same signature.
#[test]
fn a_settings_change_alone_changes_the_autosave_signature() {
    let app = App::new(net::Shared::in_memory());
    let fresh = autosave_signature(&app);
    assert_eq!(
        autosave_signature(&app),
        fresh,
        "stable while nothing changes"
    );

    app.shared.streaming().lock().store = false;
    let streaming = autosave_signature(&app);
    assert_ne!(streaming, fresh, "streaming settings");

    app.shared.scope.lock().add_origin(true, "scope.test", 443);
    let scoped = autosave_signature(&app);
    assert_ne!(scoped, streaming, "target scope");

    let mut http = webprobe_core::scan_config::http_options(&app.shared);
    http.http2_enabled = !http.http2_enabled;
    webprobe_core::scan_config::apply_http_options(&app.shared, &http);
    assert_ne!(autosave_signature(&app), scoped, "HTTP options");

    // Only the settings part moved.
    let (h, i, r, _) = autosave_signature(&app);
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

/// Typing another path in the "Project file" field leaves the recovery log
/// where it is; it moves once the project is saved there.
#[test]
fn a_path_being_typed_does_not_move_the_recovery_log() {
    use webprobe_core::project::recovery_log;
    let dir = std::env::temp_dir().join(format!("wp-ag-typed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (first, second) = (dir.join("a.json"), dir.join("b.json"));
    let mut app = App::new(net::Shared::in_memory());
    app.proj.path = first.display().to_string();
    project_io::keep_recovery_log(&mut app);
    push_history(&mut app);
    for typed in ["b", "b.js", "b.json"] {
        app.proj.typed = Some(dir.join(typed).display().to_string());
        project_io::keep_recovery_log(&mut app);
        assert_eq!(
            recovery_log::project(&app.shared).as_deref(),
            Some(first.as_path()),
            "typed {typed}"
        );
    }
    project_io::save_typed(&mut app, &egui::Context::default());
    assert!(app.proj.typed.is_none(), "{}", app.proj.status);
    project_io::keep_recovery_log(&mut app);
    assert_eq!(
        recovery_log::project(&app.shared).as_deref(),
        Some(second.as_path())
    );
    recovery_log::stop(&app.shared);
    let _ = std::fs::remove_dir_all(&dir);
    clear_notices();
}

/// An app on `dir/a.json` with one history entry, and another project in
/// `dir/b.json` named in the "Project file" field: the paths and the other
/// file's bytes.
fn typed_app(dir: &std::path::Path) -> (App, std::path::PathBuf, std::path::PathBuf, Vec<u8>) {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    let (first, second) = (dir.join("a.json"), dir.join("b.json"));
    let mut app = App::new(net::Shared::in_memory());
    app.proj.path = second.display().to_string();
    project_io::save_project(&mut app, true).unwrap();
    app.proj.path = first.display().to_string();
    push_history(&mut app);
    app.proj.typed = Some(second.display().to_string());
    let bytes = std::fs::read(&second).unwrap();
    (app, first, second, bytes)
}

fn holds_edit(file: &std::path::Path) -> bool {
    std::fs::read_to_string(file).is_ok_and(|text| text.contains("/edit"))
}

/// #1865: with another project named in the "Project file" field, every save
/// that is not the button beside it goes to the open project.
#[test]
fn only_the_save_button_writes_to_the_typed_path() {
    let dir = std::env::temp_dir().join(format!("wp-ag-typed-save-{}", std::process::id()));
    let (mut app, first, second, other) = typed_app(&dir);

    // The minute autosave.
    project_io::autosave_project(&mut app);
    webprobe_core::project::wait_for_saves();
    assert!(holds_edit(&first));
    assert_eq!(std::fs::read(&second).unwrap(), other);

    // The save on exit and the one before Open.
    std::fs::remove_file(&first).unwrap();
    project_io::save_project(&mut app, true).unwrap();
    assert!(holds_edit(&first));
    assert_eq!(std::fs::read(&second).unwrap(), other);

    // The button asks once, since a project is there, then writes and moves.
    let ctx = egui::Context::default();
    project_io::save_typed(&mut app, &ctx);
    assert_eq!(
        std::fs::read(&second).unwrap(),
        other,
        "the first click asks"
    );
    assert_eq!(app.proj.path, first.display().to_string());
    project_io::save_typed(&mut app, &ctx);
    assert!(holds_edit(&second), "{}", app.proj.status);
    assert_eq!(app.proj.path, second.display().to_string());
    assert!(app.proj.typed.is_none());
    let _ = std::fs::remove_dir_all(&dir);
    clear_notices();
}

/// #1865: a typed path that cannot be written or read leaves the session on
/// its own file, with autosave on.
#[test]
fn a_typed_path_that_fails_leaves_the_open_project() {
    let dir = std::env::temp_dir().join(format!("wp-ag-typed-fail-{}", std::process::id()));
    let (mut app, first, second, _) = typed_app(&dir);
    let ctx = egui::Context::default();

    // A file where the folder should be: no save can land there.
    let blocked = second.join("c.json").display().to_string();
    app.proj.typed = Some(blocked.clone());
    project_io::save_typed(&mut app, &ctx);
    assert_eq!(app.proj.path, first.display().to_string());
    assert_eq!(app.proj.typed.as_deref(), Some(blocked.as_str()));

    app.proj.typed = Some("  ".into());
    project_io::save_typed(&mut app, &ctx);
    assert_eq!(app.proj.path, first.display().to_string());

    app.proj.typed = Some(dir.join("none.json").display().to_string());
    project_io::restore_typed(&mut app);
    finish_opening(&mut app);
    assert_eq!(app.proj.path, first.display().to_string());
    assert!(!app.proj.load_failed);
    assert_eq!(app.shared.history.len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
    clear_notices();
}

/// #1865: Restore of a typed path saves the session it leaves to its own
/// file, as Project > Open does.
#[test]
fn restoring_a_typed_path_saves_the_open_project_first() {
    let dir = std::env::temp_dir().join(format!("wp-ag-typed-open-{}", std::process::id()));
    let (mut app, first, second, other) = typed_app(&dir);
    project_io::restore_typed(&mut app);
    finish_opening(&mut app);
    assert!(holds_edit(&first), "the session left is saved");
    assert_eq!(std::fs::read(&second).unwrap(), other);
    assert_eq!(app.proj.path, second.display().to_string());
    assert!(app.proj.typed.is_none());
    assert!(app.shared.history.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
    clear_notices();
}

fn finish_opening(app: &mut App) {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while crate::project_start::poll_opening(app) {
        assert!(std::time::Instant::now() < end, "still opening");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}
