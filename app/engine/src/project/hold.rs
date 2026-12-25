//! Which WebProbe has a project open (DL-6).
//!
//! The messages of an open project stay in its file, so another process that
//! deletes items and saves would take them from the one that has it open. A
//! session therefore holds a lock on `.<file name>.open` beside the project
//! for as long as it needs the file. A process that opens a project someone
//! else holds reads it whole, and may not save over it: not later either,
//! since what it read is then older than what the other one saved. It has to
//! open the project again first.
//!
//! The lock ends with the process, however that ends; the empty file may stay
//! after a crash and is used again. Where a file system has no locks, or the
//! directory cannot be written, nobody is refused. A build that does not know
//! the lock neither takes it nor asks for it.

use super::ProjectError;
use std::collections::{HashMap, HashSet};
use std::fs::{File, TryLockError};
use std::path::{Path, PathBuf};
use webprobe_support::sync::Mutex;

/// A lock is tried this often before it counts as held: someone may be
/// looking whether it is, which takes no time.
const TRIES: usize = 100;

struct Held {
    /// `None` where there are no locks.
    file: Option<File>,
    users: usize,
}

impl Held {
    fn give_up(self, project: &Path) {
        // Removed while it is still locked, so nobody else's goes. The standard
        // library opens files so that Windows allows that.
        let _ = webprobe_support::files::remove(&lock_path(project));
        if let Some(file) = self.file {
            unlock(&file);
        }
    }
}

/// Give a lock back at once: on Windows, closing the file does it at some later
/// time.
fn unlock(file: &File) {
    let _ = file.unlock();
}

#[derive(Default)]
struct State {
    held: HashMap<PathBuf, Held>,
    /// The projects this process read while another one held them.
    refused: HashSet<PathBuf>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

/// This process has the project open for as long as one of these is kept.
pub(super) struct Hold(PathBuf);

impl Drop for Hold {
    fn drop(&mut self) {
        let mut state = STATE.lock();
        let held = &mut state.get_or_insert_default().held;
        let Some(here) = held.get_mut(&self.0) else {
            return;
        };
        here.users -= 1;
        if here.users == 0
            && let Some(here) = held.remove(&self.0)
        {
            here.give_up(&self.0);
        }
    }
}

/// The project at `path`, however it is spelled and whether or not it is
/// there yet.
fn key(path: &Path) -> PathBuf {
    if let Ok(full) = path.canonicalize() {
        return full;
    }
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let dir = dir.unwrap_or_else(|| Path::new(".")).canonicalize();
    match (dir, path.file_name()) {
        (Ok(dir), Some(name)) => dir.join(name),
        _ => path.to_path_buf(),
    }
}

fn lock_path(project: &Path) -> PathBuf {
    let name = project.file_name().unwrap_or_default().to_string_lossy();
    project.with_file_name(format!(".{name}.open"))
}

fn in_use(path: &Path) -> ProjectError {
    ProjectError::InUse {
        path: path.to_path_buf(),
    }
}

/// Whether `file` is still the one at `path`: whoever held it may have removed
/// it between our opening and our locking it.
fn still_there(file: &File, path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let (Ok(ours), Ok(there)) = (file.metadata(), std::fs::metadata(path)) else {
            return false;
        };
        (ours.dev(), ours.ino()) == (there.dev(), there.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        path.exists()
    }
}

/// Lock the file at `path`: `Err` when another process has it, `None` where
/// that cannot be done.
fn lock(path: &Path) -> Result<Option<File>, ()> {
    for _ in 0..TRIES {
        let mut options = std::fs::OpenOptions::new();
        let opened = options.write(true).create(true).truncate(false).open(path);
        let file = match opened {
            Ok(file) => file,
            // On Windows a file someone is just removing is there until its
            // last handle is closed, and is refused with this until then.
            Err(e) if cfg!(windows) && e.kind() == std::io::ErrorKind::PermissionDenied => {
                std::thread::yield_now();
                continue;
            }
            Err(_) => return Ok(None),
        };
        match file.try_lock() {
            Ok(()) if still_there(&file, path) => return Ok(Some(file)),
            Ok(()) | Err(TryLockError::WouldBlock) => std::thread::yield_now(),
            Err(TryLockError::Error(_)) => return Ok(None),
        }
    }
    // A held file can be opened. One that never could is in a directory that
    // cannot be written.
    match File::open(path) {
        Ok(_) => Err(()),
        Err(_) => Ok(None),
    }
}

/// Hold the project at `path`. An error when another process does, or did when
/// this one read it.
pub(super) fn take(path: &Path) -> Result<Hold, ProjectError> {
    let project = key(path);
    let mut state = STATE.lock();
    let state = state.get_or_insert_default();
    if state.refused.contains(&project) {
        return Err(in_use(path));
    }
    if let Some(held) = state.held.get_mut(&project) {
        held.users += 1;
        return Ok(Hold(project));
    }
    let Ok(file) = lock(&lock_path(&project)) else {
        state.refused.insert(project);
        return Err(in_use(path));
    };
    let held = Held { file, users: 1 };
    state.held.insert(project.clone(), held);
    Ok(Hold(project))
}

fn held_elsewhere(state: &State, project: &Path) -> bool {
    if state.held.contains_key(project) {
        return false;
    }
    let Ok(file) = File::open(lock_path(project)) else {
        return false;
    };
    (0..TRIES).all(|_| match file.try_lock_shared() {
        Err(TryLockError::WouldBlock) => {
            std::thread::yield_now();
            true
        }
        Ok(()) => {
            unlock(&file);
            false
        }
        Err(TryLockError::Error(_)) => false,
    })
}

/// The project at `path` is about to be read for a session. Whether that
/// session may save to it, which it may not while another process has it.
pub(super) fn may_open(path: &Path) -> bool {
    let project = key(path);
    let mut state = STATE.lock();
    let state = state.get_or_insert_default();
    if held_elsewhere(state, &project) {
        state.refused.insert(project);
        return false;
    }
    state.refused.remove(&project);
    true
}

/// An error when a save to `path` would go over a project that another process
/// has open, or had when this one read it.
pub fn check_save(path: &Path) -> Result<(), ProjectError> {
    let project = key(path);
    let mut state = STATE.lock();
    let state = state.get_or_insert_default();
    if state.refused.contains(&project) || held_elsewhere(state, &project) {
        return Err(in_use(path));
    }
    Ok(())
}

/// Whether this process read the project at `path` while another one had it
/// open: its saves are refused until it is opened again.
pub fn is_refused(path: &Path) -> bool {
    let state = STATE.lock();
    (state.as_ref()).is_some_and(|state| state.refused.contains(&key(path)))
}

/// Give up every project, for a process that takes the place of this one.
pub fn release_all() {
    if let Some(state) = &mut *STATE.lock() {
        for (project, held) in state.held.drain() {
            held.give_up(&project);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{HistEntry, Shared};
    use crate::project::db::formats::{Begin, format_3, in_both_formats, newest};
    use crate::project::{self, ProjectData};

    in_both_formats!(a_project_is_held_while_its_messages_are_in_the_file);

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            // Its own also for a test that runs twice at a time.
            let own = rand::random::<u32>();
            let dir = std::env::temp_dir().join(format!("wp-hold-{name}-{own:08x}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn with_items(ids: std::ops::RangeInclusive<u64>) -> std::sync::Arc<Shared> {
        let shared = Shared::in_memory();
        shared.history.extend(ids.map(|id| HistEntry {
            id,
            req_raw: format!("GET /{id} HTTP/1.1\r\n\r\n").into(),
            ..Default::default()
        }));
        shared
    }

    fn captured(shared: &Shared) -> ProjectData {
        project::capture_engine(shared)
    }

    /// The second WebProbe is this process, and the first a lock like the one
    /// another process has.
    #[test]
    fn a_project_another_webprobe_has_open_is_read_and_not_saved_over() {
        let kinds: [(&str, Begin); 3] =
            [("p.wpdb", newest), ("p.wpdb", format_3), ("p.json", newest)];
        for (name, begin) in kinds {
            let dir = Dir::new(name);
            let path = dir.0.join(name);
            begin(&path);
            project::save(&path, &captured(&with_items(1..=3))).unwrap();
            let first = File::create(lock_path(&key(&path))).unwrap();
            first.lock().unwrap();

            let data = project::open(&path).unwrap();
            assert_eq!(data.history.len(), 3);
            assert!(data.history[0].request.filed_as().is_none(), "read whole");
            let second = with_items(1..=1);
            let refused = |shared: &Shared| {
                let saved = project::save(&path, &captured(shared));
                matches!(saved, Err(ProjectError::InUse { .. }))
            };
            assert!(refused(&second) && is_refused(&path));
            let known = project::recovery_log::Known::default();
            assert!(project::recovery_log::start(&second, &path, known).is_err());
            // Under another name it can be kept.
            project::save(&dir.0.join("copy.wpdb"), &captured(&second)).unwrap();

            // The first one is closed: what was read is still an old state.
            drop(first);
            assert!(refused(&second), "{name}");
            assert_eq!(project::load(&path).unwrap().history.len(), 3);
            // Opened again it is this one's.
            project::open(&path).unwrap();
            assert!(!is_refused(&path) && !refused(&second), "{name}");
        }
    }

    /// A database is saved as JSON when its name does not end in .wpdb, and the
    /// new file replaces it. Windows refuses that while the file is open.
    #[test]
    fn a_database_under_another_name_is_not_kept_open() {
        let dir = Dir::new("renamed");
        let (made, path) = (dir.0.join("p.wpdb"), dir.0.join("p.burp"));
        project::save(&made, &captured(&with_items(1..=3))).unwrap();
        std::fs::rename(&made, &path).unwrap();
        let session = Shared::in_memory();
        let data = project::open(&path).unwrap();
        session
            .history
            .replace_with(project::prepare_history(&data));
        session.history.update(2, |e| e.note = Some("n".into()));
        project::save(&path, &captured(&session)).unwrap();
        assert!(!project::db::is_db_file(&path), "saved as its name says");
        let back = project::load(&path).unwrap().history;
        assert_eq!((back.len(), back[1].note.as_deref()), (3, Some("n")));
        assert_eq!(session.history.get(3).unwrap().req_raw, back[2].request);
    }

    /// The other side: the lock is there for as long as the messages of the
    /// project are needed from its file.
    fn a_project_is_held_while_its_messages_are_in_the_file(begin: Begin) {
        let dir = Dir::new("held");
        let path = dir.0.join("p.wpdb");
        begin(&path);
        project::save(&path, &captured(&with_items(1..=3))).unwrap();
        let lock = lock_path(&key(&path));
        let session = Shared::in_memory();
        let data = project::open(&path).unwrap();
        session
            .history
            .replace_with(project::prepare_history(&data));
        drop(data);
        let another = File::open(&lock).unwrap();
        assert!(matches!(another.try_lock(), Err(TryLockError::WouldBlock)));
        drop(another);
        // Its own saves go on.
        session.history.remove_where(|e| e.id == 2);
        project::save(&path, &captured(&session)).unwrap();
        session.history.clear();
        assert!(!lock.exists(), "given up with the last row");
    }

    /// Whoever looks at the open projects, such as a save of another one, must
    /// not keep one of them open past its last user.
    #[test]
    fn a_look_at_the_open_projects_does_not_hold_them() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = Dir::new("looked-at");
        let path = dir.0.join("p.wpdb");
        project::save(&path, &captured(&with_items(1..=3))).unwrap();
        let lock = lock_path(&key(&path));
        let done = AtomicBool::new(false);
        let held = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    project::db::loading();
                }
            });
            let held = (0..200).filter(|_| {
                drop(project::open(&path).unwrap());
                lock.exists()
            });
            let held = held.count();
            done.store(true, Ordering::SeqCst);
            held
        });
        assert_eq!(held, 0, "times it was still held");
    }
}
