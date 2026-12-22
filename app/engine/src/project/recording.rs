//! The session's side of a database project that is open: which file its
//! history is written to as it is recorded ([`super::db::writer`]), and how
//! that starts, is saved and ends.
//!
//! A front end turns it on once: [`enable`] where the tools of the REST API
//! open and save the project (headless `api` and `proxy`),
//! [`enable_for_front_end`] where a window does and the tools only look on
//! (the desktop app). Until then these functions save and load as
//! [`super::save`] and [`super::load`] do.
//!
//! Most of them wait for the disk. A thread that must not, such as the one
//! that draws a window, asks [`recorded_path`] and [`step`], which never
//! wait, and has the rest done by [`in_background`].
//!
//! A JSON project is never recorded into: it can only be written whole.

use super::db::writer::{HistoryWriter, Known, Stats};
use super::db::{self, Generation};
use super::{ProjectData, ProjectError, ProjectHistory};
use crate::net::Shared;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use webprobe_support::sync::{Mutex, MutexGuard};

crate::net::tool_slot!(
    /// [`Recording`] as a tool-state slot of `Shared`.
    pub RecordingSlot(Recording)
);

/// Where a session's history is written as it is recorded.
#[derive(Default)]
pub struct Recording {
    /// Held while the file is worked on, which can take as long as the disk.
    work: Mutex<Work>,
    /// Never held for longer than a look.
    seen: Mutex<Seen>,
}

#[derive(Default)]
struct Work {
    /// The database this session's content was last read from, and its state
    /// then: [`start`] continues such a file instead of writing it whole.
    loaded: Option<(PathBuf, Generation)>,
    writer: Option<HistoryWriter>,
}

#[derive(Default)]
struct Seen {
    /// Who opens and saves the project; None: nothing is recorded.
    driver: Option<Driver>,
    /// The file `Work::writer` writes to.
    recorded: Option<PathBuf>,
    /// What [`in_background`] has to do still, the first one being done.
    steps: VecDeque<Step>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Driver {
    Tools,
    FrontEnd,
}

/// Work on the project file that a front end shows while it lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Starting,
    Saving,
    Closing,
}

impl Step {
    pub fn label(self) -> &'static str {
        match self {
            Step::Starting => "Preparing the project file...",
            Step::Saving => "Saving the project...",
            Step::Closing => "Closing the project...",
        }
    }
}

/// [`Work`], locked. What the front end sees of it is brought up to date when
/// this is dropped.
struct Working<'a> {
    work: MutexGuard<'a, Work>,
    seen: &'a Mutex<Seen>,
}

impl Drop for Working<'_> {
    fn drop(&mut self) {
        self.seen.lock().recorded = self.work.writer.as_ref().map(|w| w.path().to_path_buf());
    }
}

impl Recording {
    fn work(&self) -> Working<'_> {
        Working {
            work: self.work.lock(),
            seen: &self.seen,
        }
    }

    fn is_on(&self) -> bool {
        self.seen.lock().driver.is_some()
    }
}

fn slot(shared: &Shared) -> RecordingSlot {
    shared.tool_state.get_or_insert()
}

/// Record into the database projects this session opens or saves first, also
/// when a tool of the REST API or MCP does that.
pub fn enable(shared: &Shared) {
    slot(shared).seen.lock().driver = Some(Driver::Tools);
}

/// The same for a front end with a project of its own: it calls [`start`],
/// [`save`] and [`stop`] when that project changes, and a tool that opens or
/// saves another file does not move the recording there.
pub fn enable_for_front_end(shared: &Shared) {
    slot(shared).seen.lock().driver = Some(Driver::FrontEnd);
}

/// Record nothing from here on; a recording that runs is not ended by this.
pub fn disable(shared: &Shared) {
    slot(shared).seen.lock().driver = None;
}

pub fn is_on(shared: &Shared) -> bool {
    slot(shared).is_on()
}

/// The file history is written to as it is recorded. Never waits.
pub fn recorded_path(shared: &Shared) -> Option<PathBuf> {
    slot(shared).seen.lock().recorded.clone()
}

/// What is being done to the project file in the background, if anything.
/// Never waits.
pub fn step(shared: &Shared) -> Option<Step> {
    slot(shared).seen.lock().steps.front().copied()
}

/// Do `work` on the project file at `path` on the save worker, in order with
/// every other save and every other call of this; `done` gets the result
/// there. [`step`] tells of it from now until just before that, and the front
/// end is woken afterwards.
pub fn in_background(
    shared: &Arc<Shared>,
    step: Step,
    path: &Path,
    work: impl FnOnce(&Shared) -> Result<(), ProjectError> + Send + 'static,
    done: impl FnOnce(Result<(), ProjectError>) + Send + 'static,
) {
    slot(shared).seen.lock().steps.push_back(step);
    let (shared, path) = (shared.clone(), path.to_path_buf());
    super::run_after_saves(Box::new(move || {
        let working = std::panic::AssertUnwindSafe(|| work(&shared));
        let result =
            std::panic::catch_unwind(working).unwrap_or(Err(ProjectError::SavePanicked { path }));
        slot(&shared).seen.lock().steps.pop_front();
        done(result);
        shared.wake();
    }));
}

/// Read the project at `path` for this session: [`super::load`], and
/// [`start`] can continue the file if it is a database. What a killed
/// process left beside it is taken in first, and the event log says how many
/// items that saved.
pub fn load(shared: &Shared, path: &Path) -> Result<ProjectData, ProjectError> {
    let (data, generation) = if db::is_db_file(path) {
        let recovered = db::recover(path);
        let read = db::load_with_generation(path)?;
        if let Some(n) = recovered {
            shared.log(&webprobe_support::util::plurals(format!(
                "The last session did not close {}: {n} history item(s) recorded after its last save were recovered",
                path.display()
            )));
        }
        read
    } else {
        (super::load(path)?, None)
    };
    slot(shared).work().work.loaded = generation.map(|g| (path.to_path_buf(), g));
    Ok(data)
}

/// The session is about to get what this process just saved whole to the
/// database at `path`: [`start`] can continue that file as after a [`load`].
pub fn saved_for_opening(shared: &Shared, path: &Path) {
    let generation = db::written_generation(path);
    slot(shared).work().work.loaded = generation.map(|g| (path.to_path_buf(), g));
}

/// Write the session's history to the project at `path` from here on, once
/// the project's content is in the session. `history` is what [`load`] read,
/// and empty for a new project; `rest` is everything else of the project,
/// asked for when the file has to be written whole first. True when the
/// history is recorded; false when that is not on or `path` is not a
/// database project. After an error the project is saved whole, as always.
pub fn start(
    shared: &Shared,
    path: &Path,
    history: Vec<ProjectHistory>,
    rest: impl FnOnce() -> ProjectData,
) -> Result<bool, ProjectError> {
    let slot = slot(shared);
    let mut held = slot.work();
    let loaded = held.work.loaded.take_if(|loaded| loaded.0 == path);
    if !slot.is_on() || !db::is_db_path(path) {
        return Ok(false);
    }
    if let Some(writer) = held.work.writer.take() {
        shared.history.detach();
        writer.close()?;
    }
    let known = loaded.as_ref().map(|(_, generation)| Known {
        generation,
        history: &history,
    });
    held.work.writer = Some(HistoryWriter::start(&shared.history, path, known, rest)?);
    Ok(true)
}

/// [`start`] for a tool that opened a project: false, and nothing done, where
/// a front end says which file is the project.
pub fn start_by_tool(
    shared: &Shared,
    path: &Path,
    history: Vec<ProjectHistory>,
    rest: impl FnOnce() -> ProjectData,
) -> Result<bool, ProjectError> {
    if slot(shared).seen.lock().driver != Some(Driver::Tools) {
        return Ok(false);
    }
    start(shared, path, history, rest)
}

/// Save the session to `path`: `rest` is everything but the history (see
/// [`super::capture_engine_rest`]). The project that is recorded into needs
/// only that and what is still in the queue; any other file is written whole.
/// A database that is saved when nothing is recorded yet is recorded into
/// from then on; saving to a second file makes a copy and changes nothing
/// about the first.
pub fn save(shared: &Shared, path: &Path, rest: ProjectData) -> Result<(), ProjectError> {
    save_with(shared, path, rest, slot(shared).is_on())
}

/// [`save`] for a tool: where a front end says which file is the project, a
/// file saved by a tool is not recorded into.
pub fn save_by_tool(shared: &Shared, path: &Path, rest: ProjectData) -> Result<(), ProjectError> {
    let start = slot(shared).seen.lock().driver == Some(Driver::Tools);
    save_with(shared, path, rest, start)
}

fn save_with(
    shared: &Shared,
    path: &Path,
    rest: ProjectData,
    start: bool,
) -> Result<(), ProjectError> {
    let slot = slot(shared);
    let mut held = slot.work();
    if let Some(writer) = held.work.writer.as_ref().filter(|w| w.is_at(path)) {
        let saved = writer.save(&rest);
        if saved.is_ok() || !writer.is_stopped() {
            return saved;
        }
        // The file is not what the writer left. The history in memory is
        // whole, so the file is written again from it.
        shared.history.detach();
        held.work.writer = None;
    }
    let whole = save_whole(shared, path, rest)?;
    if start && held.work.writer.is_none() {
        continue_saved(shared, &mut held.work, path, &whole);
    }
    Ok(())
}

/// Save As: the session is the project at `path` from here on. That file is
/// written whole; then the one recorded into before is closed, with the
/// history up to now and the rest as last saved, and the recording goes on in
/// the new one, if it is a database. When `path` cannot be written, nothing
/// changes.
pub fn save_as(shared: &Shared, path: &Path, rest: ProjectData) -> Result<(), ProjectError> {
    let slot = slot(shared);
    let mut held = slot.work();
    let moves = |w: &HistoryWriter| !w.is_at(path);
    if !held.work.writer.as_ref().is_some_and(moves) {
        drop(held);
        return save(shared, path, rest);
    }
    let whole = save_whole(shared, path, rest)?;
    if let Some(old) = held.work.writer.take() {
        shared.history.detach();
        if let Err(e) = old.close() {
            // The new file has everything.
            shared.log(&e.to_string());
        }
    }
    if slot.is_on() {
        continue_saved(shared, &mut held.work, path, &whole);
    }
    Ok(())
}

fn save_whole(
    shared: &Shared,
    path: &Path,
    rest: ProjectData,
) -> Result<ProjectData, ProjectError> {
    let mut whole = rest;
    whole.history = super::capture_history(shared);
    super::save(path, &whole)?;
    Ok(whole)
}

/// Record into the file at `path`, which was just saved as `whole`, if it is a
/// database. The save itself is done, so a failure is only logged.
fn continue_saved(shared: &Shared, work: &mut Work, path: &Path, whole: &ProjectData) {
    if !db::is_db_path(path) {
        return;
    }
    let generation = db::written_generation(path);
    let known = generation.as_ref().map(|generation| Known {
        generation,
        history: &whole.history,
    });
    match HistoryWriter::start(&shared.history, path, known, || whole.clone()) {
        Ok(writer) => work.writer = Some(writer),
        Err(e) => shared.log(&e.to_string()),
    }
}

/// [`save`] for a session that leaves its project: the file is closed after
/// it. When the save fails the file stays open and is recorded into as before.
pub fn finish(shared: &Shared, path: &Path, rest: ProjectData) -> Result<(), ProjectError> {
    save_with(shared, path, rest, false)?;
    stop(shared)
}

/// Write what is still in the queue and close the file, if history is
/// recorded into one. After an error the file lacks the last of the history,
/// which the session still has.
pub fn stop(shared: &Shared) -> Result<(), ProjectError> {
    let slot = slot(shared);
    let mut held = slot.work();
    let Some(writer) = held.work.writer.take() else {
        return Ok(());
    };
    shared.history.detach();
    writer.close()
}

/// How the writer is doing, while history is recorded.
pub fn stats(shared: &Shared) -> Option<Stats> {
    let slot = slot(shared);
    let held = slot.work();
    held.work.writer.as_ref().map(HistoryWriter::stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::HistEntry;
    use crate::project::{apply_engine_content, capture_engine_rest};

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "webprobe-recording-test-{}-{:016x}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn item(id: u64) -> HistEntry {
        HistEntry {
            id,
            method: "GET".into(),
            host: "a.example".into(),
            port: 80,
            path: format!("/{id}"),
            req_raw: format!("GET /{id} HTTP/1.1\r\n\r\n").into(),
            ..Default::default()
        }
    }

    fn ids(path: &Path) -> Vec<u64> {
        let data = crate::project::load(path).unwrap();
        data.history.iter().map(|e| e.id).collect()
    }

    #[test]
    fn the_first_save_of_a_database_starts_the_recording() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let shared = Shared::in_memory();
        enable(&shared);
        shared.push_history(item(1));
        save(&shared, &path, capture_engine_rest(&shared)).unwrap();
        assert!(db::writer::is_recorded(&path));
        // No save after this one.
        shared.push_history(item(2));
        assert_eq!(ids(&path), [1, 2]);
        // A second file is a copy; the first is still the one recorded into.
        let copy = dir.0.join("copy.wpdb");
        save(&shared, &copy, capture_engine_rest(&shared)).unwrap();
        assert!(!db::writer::is_recorded(&copy));
        shared.push_history(item(3));
        assert_eq!(ids(&copy), [1, 2]);
        finish(&shared, &path, capture_engine_rest(&shared)).unwrap();
        assert!(!db::writer::is_recorded(&path));
        assert_eq!(ids(&path), [1, 2, 3]);
        // The session goes on; the file does not.
        shared.push_history(item(4));
        assert_eq!(ids(&path), [1, 2, 3]);
    }

    #[test]
    fn an_opened_database_is_continued_and_keeps_its_settings() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let project = ProjectData {
            listener_port: 9191,
            history: (1..=3)
                .map(|id| ProjectHistory::from_entry(&item(id)))
                .collect(),
            ..Default::default()
        };
        crate::project::save(&path, &project).unwrap();
        let shared = Shared::in_memory();
        enable(&shared);
        let mut data = load(&shared, &path).unwrap();
        apply_engine_content(&shared, &data);
        let history = std::mem::take(&mut data.history);
        let started = start(&shared, &path, history, || {
            panic!("the file is as it was read: it is not written whole")
        });
        assert!(started.unwrap());
        shared.push_history(item(4));
        stop(&shared).unwrap();
        assert_eq!(ids(&path), [1, 2, 3, 4]);
        assert_eq!(crate::project::load(&path).unwrap().listener_port, 9191);
    }

    #[test]
    fn json_projects_and_a_front_end_that_did_not_ask_are_not_recorded() {
        let dir = TestDir::new();
        let shared = Shared::in_memory();
        shared.push_history(item(1));
        let database = dir.0.join("p.wpdb");
        save(&shared, &database, capture_engine_rest(&shared)).unwrap();
        assert!(!db::writer::is_recorded(&database));
        enable(&shared);
        let json = dir.0.join("p.burp");
        save(&shared, &json, capture_engine_rest(&shared)).unwrap();
        assert!(!start(&shared, &json, Vec::new(), ProjectData::default).unwrap());
        assert!(stats(&shared).is_none());
        shared.push_history(item(2));
        assert_eq!(ids(&json), [1]);
        assert_eq!(ids(&database), [1]);
    }

    #[test]
    fn a_file_another_program_wrote_is_written_whole_by_the_next_save() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let shared = Shared::in_memory();
        enable(&shared);
        shared.push_history(item(1));
        save(&shared, &path, capture_engine_rest(&shared)).unwrap();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch(
                "DELETE FROM history; UPDATE meta SET value = x'00' WHERE key = 'generation';",
            )
            .unwrap();
        shared.push_history(item(2));
        save(&shared, &path, capture_engine_rest(&shared)).unwrap();
        // Nothing of this session is missing, and it is recorded again.
        shared.push_history(item(3));
        assert_eq!(ids(&path), [1, 2, 3]);
        stop(&shared).unwrap();
    }

    /// A window with a project of its own: what a tool opens or saves is not
    /// recorded into, and Save As takes the recording to the new file.
    #[test]
    fn a_front_end_decides_which_file_is_recorded_into() {
        let dir = TestDir::new();
        let (first, second) = (dir.0.join("a.wpdb"), dir.0.join("b.wpdb"));
        let shared = Shared::in_memory();
        enable_for_front_end(&shared);
        shared.push_history(item(1));
        save_by_tool(&shared, &first, capture_engine_rest(&shared)).unwrap();
        let nothing = ProjectData::default;
        assert!(!start_by_tool(&shared, &first, Vec::new(), nothing).unwrap());
        assert_eq!(recorded_path(&shared), None);

        save_as(&shared, &first, capture_engine_rest(&shared)).unwrap();
        assert_eq!(recorded_path(&shared).as_deref(), Some(first.as_path()));
        shared.push_history(item(2));
        save_as(&shared, &second, capture_engine_rest(&shared)).unwrap();
        assert_eq!(recorded_path(&shared).as_deref(), Some(second.as_path()));
        shared.push_history(item(3));
        assert!(!db::writer::is_recorded(&first));
        assert!(!dir.0.join("a.wpdb-wal").exists());
        assert_eq!(ids(&first), [1, 2]);
        assert_eq!(ids(&second), [1, 2, 3]);
        // To a file that cannot be written: nothing moves.
        let nowhere = dir.0.join("a.wpdb/under-a-file.wpdb");
        assert!(save_as(&shared, &nowhere, capture_engine_rest(&shared)).is_err());
        assert_eq!(recorded_path(&shared).as_deref(), Some(second.as_path()));
        stop(&shared).unwrap();
        assert_eq!(recorded_path(&shared), None);
    }

    #[test]
    fn background_work_keeps_its_order_and_is_seen_until_it_is_done() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let shared = Shared::in_memory();
        enable_for_front_end(&shared);
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let said = Arc::new(Mutex::new(Vec::new()));
        let say = |what: &'static str| {
            let said = said.clone();
            move |r: Result<(), ProjectError>| said.lock().push((what, r.is_ok()))
        };
        let hangs = move |_: &Shared| -> Result<(), ProjectError> {
            let _ = wait.recv();
            panic!("contained by the test")
        };
        in_background(&shared, Step::Starting, &path, hangs, say("panics"));
        let rest = capture_engine_rest(&shared);
        let to = path.clone();
        let saves = move |shared: &Shared| save(shared, &to, rest);
        in_background(&shared, Step::Saving, &path, saves, say("saves"));
        // Neither of these waits for the work that hangs.
        assert_eq!(step(&shared), Some(Step::Starting));
        assert_eq!(recorded_path(&shared), None);
        go.send(()).unwrap();
        crate::project::wait_for_saves();
        assert_eq!(step(&shared), None);
        assert_eq!(*said.lock(), [("panics", false), ("saves", true)]);
        assert_eq!(recorded_path(&shared), Some(path));
        stop(&shared).unwrap();
    }

    /// The file and its `-wal` as a killed process leaves them: opened as
    /// usual, and the event log says once what was not in the last save.
    #[test]
    fn opening_after_a_kill_says_once_how_much_was_recovered() {
        let dir = TestDir::new();
        let path = dir.0.join("p.wpdb");
        let shared = Shared::in_memory();
        enable(&shared);
        shared.push_history(item(1));
        save(&shared, &path, capture_engine_rest(&shared)).unwrap();
        shared.push_history(item(2));
        save(&shared, &path, capture_engine_rest(&shared)).unwrap();
        shared.push_history(item(3));
        shared.push_history(item(4));
        // Reading it commits what is in the queue.
        assert_eq!(ids(&path), [1, 2, 3, 4]);
        let killed = dir.0.join("killed.wpdb");
        std::fs::copy(&path, &killed).unwrap();
        std::fs::copy(dir.0.join("p.wpdb-wal"), dir.0.join("killed.wpdb-wal")).unwrap();
        stop(&shared).unwrap();

        // Under another name, as the recovery prompt moves it aside.
        let aside = dir.0.join("aside.wpdb");
        db::move_file(&killed, &aside).unwrap();
        let next = Shared::in_memory();
        let said = |n: usize| {
            let events = next.events.lock();
            let about = events.iter().filter(|line| line.contains("recovered"));
            assert_eq!(about.clone().count(), n, "{events:?}");
            assert!(about.clone().all(|line| line.contains("2 history items")));
        };
        assert_eq!(load(&next, &aside).unwrap().history.len(), 4);
        said(1);
        assert_eq!(load(&next, &aside).unwrap().history.len(), 4);
        said(1);
        // A project that was closed has nothing to say.
        load(&next, &path).unwrap();
        said(1);
    }
}
