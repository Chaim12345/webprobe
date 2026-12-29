//! Settings > Project > Automatic backup: every so many minutes the project
//! is written to `<project file name>.backup` beside it. The copy is made
//! from the same snapshot a save takes, written under a part name and renamed
//! into place only when complete, so a backup that fails leaves the previous
//! one as it was. Of a database the file is copied first, and only what is not
//! saved yet is written to the copy.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use webprobe_core::net::ScopeRules;
use webprobe_core::project::{self, ProjectData, ProjectError, SaveData, SaveDone};
use webprobe_core::project_files::trust;

use crate::App;

/// `<project file name>.backup`, beside the project.
pub fn backup_path(project: &Path) -> PathBuf {
    let mut name = project.file_name().unwrap_or_default().to_os_string();
    name.push(".backup");
    project.with_file_name(name)
}

/// The name a backup is written under. It keeps the project's extension,
/// which is what decides between the database and the JSON form.
fn part_path(project: &Path) -> PathBuf {
    let stem = project.file_stem().unwrap_or_default().to_string_lossy();
    let name = match project.extension() {
        Some(ext) => format!(".{stem}.backup-part.{}", ext.to_string_lossy()),
        None => format!(".{stem}.backup-part"),
    };
    project.with_file_name(name)
}

/// Queue a backup of what `data` makes, on the save worker, for the project
/// at `path`. With a `scope`, of what is in it only.
pub fn write_backup(path: &Path, scope: Option<ScopeRules>, data: SaveData, done: SaveDone) {
    let part = part_path(path);
    let target = backup_path(path);
    let written = part.clone();
    project::backup_in_background(
        // What the scope leaves out must not be copied.
        scope.is_none().then(|| path.to_path_buf()),
        part,
        Box::new(move || {
            let mut data = data();
            if let Some(scope) = scope {
                keep_in_scope(&mut data, &scope);
            }
            data
        }),
        Box::new(move |result| {
            let result = result.and_then(|()| {
                // Traffic, cookies and findings: private like the project.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(&written, std::fs::Permissions::from_mode(0o600));
                }
                // Another WebProbe may have the last backup open as a project.
                project::hold::check_save(&target)?;
                webprobe_core::files::replace(&written, &target).map_err(|source| {
                    ProjectError::Replace {
                        path: target.clone(),
                        source,
                    }
                })
            });
            if result.is_err() {
                let _ = webprobe_core::files::remove(&written);
            }
            done(result);
        }),
    );
}

/// "Include in-scope items only": drop the recorded traffic the target
/// scope does not cover, and what could not be read. Everything else is kept.
pub fn keep_in_scope(data: &mut ProjectData, scope: &ScopeRules) {
    let inside = |https: bool, host: &str, port: u16, path: &str| {
        scope.in_scope_exchange(https, host, port, path)
    };
    data.history.keep(inside);
    data.crawl_items
        .retain(|h| inside(h.https, &h.host, h.port, &h.path));
    data.logger
        .retain(|e| inside(e.https, &e.host, e.port, &e.path));
    // A WebSocket message records only its host.
    data.websockets.retain(|w| {
        scope.in_scope(&format!("https://{}/", w.host))
            || scope.in_scope(&format!("http://{}/", w.host))
    });
    // A Comparer item is the user's; the request it came with is traffic.
    for sent in &mut data.editors.comparer_sent {
        *sent = sent.take().filter(|s| {
            let request = webprobe_core::util::b64_decode(&s.request).unwrap_or_default();
            let line = request.split(|b| *b == b'\n').next().unwrap_or_default();
            let line = String::from_utf8_lossy(line);
            let path = line.split_whitespace().nth(1).unwrap_or("/");
            inside(s.https, &s.host, s.port, path)
        });
    }
    // Nobody can say whose traffic it is. The project itself keeps it.
    data.kept.clear();
}

/// Whether the session is a project that can be backed up: the cases the
/// autosave leaves alone, and a temporary project, have none.
fn backed_up(app: &App, temporary: bool) -> bool {
    !temporary
        && crate::autosave_enabled()
        && !app.proj.load_failed
        && !app.proj.restoring_at_start()
        && !app.proj.chooser.open
        && app.proj.team.is_none()
        && !app.eng.suppress_autosave
}

/// Make a backup when one is due. Called once a frame; `temporary` says the
/// project is a temporary one.
pub fn tick(app: &mut App, temporary: bool) {
    let (enabled, minutes, in_scope_only) = crate::ui_prefs::with(|p| {
        (
            p.suite.backup_enabled,
            p.suite.backup_minutes,
            p.suite.backup_in_scope_only,
        )
    });
    let every = Duration::from_secs(u64::from(minutes) * 60);
    if !enabled || app.proj.backup_at.elapsed() < every || !backed_up(app, temporary) {
        return;
    }
    app.proj.backup_at = Instant::now();
    let scope = in_scope_only.then(|| app.shared.scope.lock().clone());
    queue(app, scope);
}

/// Queue a backup of the session, of what is in `scope` only when there is one.
fn queue(app: &mut App, scope: Option<ScopeRules>) {
    // As the autosave does it: a long history is gone through on the worker.
    let (data, recorded) = crate::project_io::project_parts(app);
    let project = PathBuf::from(&app.proj.path);
    let id = webprobe_core::ext_calls::project_id(&app.shared);
    write_backup(
        &project.clone(),
        scope,
        Box::new(move || recorded.put_into(data)),
        Box::new(move |result| match result {
            Ok(()) => note_backup(&project, &id),
            Err(e) => crate::feedback::toast(
                crate::feedback::Level::Error,
                format!("Project backup failed, the previous backup is kept: {e}"),
            ),
        }),
    );
}

/// The backup of a project this computer saved opens without a question, as
/// the project does. One that was opened without its settings, and not saved
/// since, is not known: its backup began as a copy of that file.
fn note_backup(project: &Path, id: &str) {
    if trust::is_known(project, id) {
        trust::note(&backup_path(project), id);
    }
}

/// "Delete backup file on clean shutdown": only once the project itself has
/// been saved (`saved`).
pub fn on_exit(app: &App, saved: bool) {
    let delete = crate::ui_prefs::with(|p| p.suite.backup_enabled && p.suite.backup_delete_on_exit);
    if delete && saved {
        project::wait_for_saves();
        let backup = backup_path(Path::new(&app.proj.path));
        // Not one that another WebProbe works on.
        if project::hold::check_save(&backup).is_ok()
            && let Err(e) = webprobe_core::files::remove(&backup)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(target: "webprobe", event_code = "project.backup.not_removed", error = %e, "The backup could not be removed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webprobe_core::net::{ScopeRule, ScopeRules};

    /// A project that sends all traffic to a proxy: opening one that this
    /// computer did not save asks first.
    fn proxied(path: &Path) -> App {
        let mut app = App::new(crate::net::Shared::in_memory());
        app.proj.ask_trust = true;
        app.proj.path = path.display().to_string();
        {
            let mut upstream = app.shared.egress.upstream.lock();
            upstream.kind = webprobe_core::upstream::UpstreamKind::Http;
            upstream.host = "proxy.example".into();
            upstream.port = "3128".into();
        }
        app
    }

    /// Whether opening the backup of `path` asks for trust.
    fn asks(app: &App, path: &Path) -> bool {
        let backup = backup_path(path);
        let data = project::load(&backup).expect("the backup loads");
        !crate::project_trust::question(app, &backup.display().to_string(), &data).is_empty()
    }

    #[test]
    fn only_the_backup_of_a_known_project_opens_without_a_question() {
        for name in ["own.json", "own.wpdb"] {
            let dir =
                std::env::temp_dir().join(format!("wp-backup-known-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join(name);
            let mut app = proxied(&path);
            queue(&mut app, None);
            project::wait_for_saves();
            assert!(asks(&app, &path), "{name}: nobody saved this project here");
            crate::project_io::save_project(&mut app, true).expect("saved");
            queue(&mut app, None);
            project::wait_for_saves();
            assert!(!asks(&app, &path), "{name}: the user's own backup");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_backup_is_a_valid_project_and_a_failed_one_leaves_the_previous() {
        for name in ["project.json", "project.wpdb"] {
            let dir = std::env::temp_dir().join(format!("wp-backup-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join(name);
            let data = ProjectData {
                project_id: "first".into(),
                ..Default::default()
            };
            let first = data.clone();
            write_backup(
                &path,
                None,
                Box::new(move || first),
                Box::new(|r| r.expect("backup")),
            );
            project::wait_for_saves();
            let backup = backup_path(&path);
            assert_eq!(backup, dir.join(format!("{name}.backup")));
            assert_eq!(project::load(&backup).expect("loads").project_id, "first");
            assert!(!part_path(&path).exists());
            // A folder where the part file goes makes the write fail.
            std::fs::create_dir_all(part_path(&path).join("x")).unwrap();
            let failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let seen = failed.clone();
            let second = ProjectData {
                project_id: "second".into(),
                ..data
            };
            write_backup(
                &path,
                None,
                Box::new(move || second),
                Box::new(move |r| seen.store(r.is_err(), std::sync::atomic::Ordering::SeqCst)),
            );
            project::wait_for_saves();
            assert!(failed.load(std::sync::atomic::Ordering::SeqCst), "{name}");
            assert_eq!(project::load(&backup).expect("kept").project_id, "first");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The last backup may be open as a project in this session: the next one
    /// takes its place, and the session keeps its messages.
    #[test]
    fn a_backup_that_is_open_as_a_project_is_replaced() {
        let dir = std::env::temp_dir().join(format!("wp-backup-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.wpdb");
        let with = |id: u64| {
            let e = webprobe_core::net::HistEntry {
                id,
                req_raw: format!("GET /{id} HTTP/1.1\r\n\r\n").into(),
                ..Default::default()
            };
            ProjectData {
                history: vec![project::ProjectHistory::from_entry(&e)].into(),
                ..Default::default()
            }
        };
        let write = |id: u64| {
            let data = with(id);
            write_backup(
                &path,
                None,
                Box::new(move || data),
                Box::new(|r| r.expect("backup")),
            );
            project::wait_for_saves();
        };
        write(1);
        let backup = backup_path(&path);
        let session = webprobe_core::net::Shared::in_memory();
        let data = project::open(&backup).unwrap();
        session
            .history
            .replace_with(project::prepare_history(&data));
        write(2);
        assert_eq!(project::load(&backup).unwrap().history.ids(), [2]);
        assert_eq!(
            session.history.get(1).unwrap().req_raw,
            "GET /1 HTTP/1.1\r\n\r\n"
        );
        drop(session);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn in_scope_only_drops_traffic_outside_the_scope() {
        let item = |host: &str| {
            project::ProjectHistory::from_entry(&{
                webprobe_core::net::HistEntry {
                    host: host.into(),
                    port: 443,
                    https: true,
                    path: "/".into(),
                    ..Default::default()
                }
            })
        };
        let mut data = ProjectData {
            history: vec![item("api.test"), item("h.test")].into(),
            ..Default::default()
        };
        let scope = ScopeRules::new(vec![ScopeRule::include("api.test", false)]);
        keep_in_scope(&mut data, &scope);
        let hosts: Vec<&str> = data.history.iter().map(|h| h.host.as_str()).collect();
        assert_eq!(hosts, ["api.test"]);
    }

    /// A backup of everything is a copy of the project's file. One of in-scope
    /// items only is not: what is deleted from a copy stays readable in it.
    #[test]
    fn nothing_outside_the_scope_is_in_the_bytes_of_a_backup() {
        let dir = std::env::temp_dir().join(format!("wp-backup-scope-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.wpdb");
        let item = |id: u64, host: &str| {
            project::ProjectHistory::from_entry(&webprobe_core::net::HistEntry {
                id,
                host: host.into(),
                port: 443,
                https: true,
                path: "/".into(),
                req_raw: format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into(),
                ..Default::default()
            })
        };
        let data = ProjectData {
            history: vec![item(1, "api.test"), item(2, "outside.test")].into(),
            ..Default::default()
        };
        project::save(&path, &data).unwrap();
        let has = |file: &Path, host: &str| {
            let host = format!("Host: {host}");
            let bytes = std::fs::read(file).unwrap();
            bytes.windows(host.len()).any(|w| w == host.as_bytes())
        };
        let scope = ScopeRules::new(vec![ScopeRule::include("api.test", false)]);
        for scope in [None, Some(scope)] {
            let whole = scope.is_none();
            // Left by a backup of everything that was cut short.
            std::fs::copy(&path, part_path(&path)).unwrap();
            let all = data.clone();
            write_backup(
                &path,
                scope,
                Box::new(move || all),
                Box::new(|r| r.expect("backup")),
            );
            project::wait_for_saves();
            let backup = backup_path(&path);
            assert!(has(&backup, "api.test"));
            assert_eq!(has(&backup, "outside.test"), whole);
            let ids: &[u64] = if whole { &[1, 2] } else { &[1] };
            assert_eq!(project::load(&backup).unwrap().history.ids(), ids);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
