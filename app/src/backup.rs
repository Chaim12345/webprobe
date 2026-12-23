//! Settings > Project > Automatic backup: every so many minutes the project
//! is written to `<project file name>.backup` beside it. The copy is made
//! from the same snapshot a save takes, written under a part name and renamed
//! into place only when complete, so a backup that fails leaves the previous
//! one as it was.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use webprobe_core::net::ScopeRules;
use webprobe_core::project::{self, ProjectData, ProjectError, SaveData, SaveDone};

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
/// at `path`.
pub fn write_backup(path: &Path, data: SaveData, done: SaveDone) {
    let part = part_path(path);
    let target = backup_path(path);
    let written = part.clone();
    project::save_made_in_background(
        part,
        data,
        Box::new(move |result| {
            let result = result.and_then(|()| {
                // Traffic, cookies and findings: private like the project.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(&written, std::fs::Permissions::from_mode(0o600));
                }
                std::fs::rename(&written, &target).map_err(|source| ProjectError::Replace {
                    path: target.clone(),
                    source,
                })
            });
            if result.is_err() {
                let _ = std::fs::remove_file(&written);
            }
            done(result);
        }),
    );
}

/// "Include in-scope items only": drop the recorded traffic the target
/// scope does not cover. Everything else is kept.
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
    // As the autosave does it: a long history is gone through on the worker.
    let (data, recorded) = crate::project_io::project_parts(app);
    let scope = in_scope_only.then(|| app.shared.scope.lock().clone());
    write_backup(
        Path::new(&app.proj.path),
        Box::new(move || {
            let mut data = recorded.put_into(data);
            if let Some(scope) = scope {
                keep_in_scope(&mut data, &scope);
            }
            data
        }),
        Box::new(|result| {
            if let Err(e) = result {
                crate::feedback::toast(
                    crate::feedback::Level::Error,
                    format!("Project backup failed, the previous backup is kept: {e}"),
                );
            }
        }),
    );
}

/// "Delete backup file on clean shutdown": only once the project itself has
/// been saved (`saved`).
pub fn on_exit(app: &App, saved: bool) {
    let delete = crate::ui_prefs::with(|p| p.suite.backup_enabled && p.suite.backup_delete_on_exit);
    if delete && saved {
        project::wait_for_saves();
        let _ = std::fs::remove_file(backup_path(Path::new(&app.proj.path)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webprobe_core::net::{ScopeRule, ScopeRules};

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
                Box::new(move || second),
                Box::new(move |r| seen.store(r.is_err(), std::sync::atomic::Ordering::SeqCst)),
            );
            project::wait_for_saves();
            assert!(failed.load(std::sync::atomic::Ordering::SeqCst), "{name}");
            assert_eq!(project::load(&backup).expect("kept").project_id, "first");
            let _ = std::fs::remove_dir_all(&dir);
        }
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
}
