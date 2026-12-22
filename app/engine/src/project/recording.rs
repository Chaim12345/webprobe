//! The session's side of a database project that is open: which file its
//! history is written to as it is recorded ([`super::db::writer`]), and how
//! that starts, is saved and ends.
//!
//! A front end turns it on once with [`enable`]; until then these functions
//! save and load as [`super::save`] and [`super::load`] do. The headless
//! `proxy` and `api` commands turn it on. The desktop app does not yet: it
//! has its own idea of which file is the project (temporary projects, the
//! recovery prompt), which has to follow a recording first.
//!
//! A JSON project is never recorded into: it can only be written whole.

use super::db::writer::{HistoryWriter, Known, Stats};
use super::db::{self, Generation};
use super::{ProjectData, ProjectError, ProjectHistory};
use crate::net::Shared;
use std::path::{Path, PathBuf};
use webprobe_support::sync::Mutex;

crate::net::tool_slot!(
    /// [`Recording`] as a tool-state slot of `Shared`.
    pub RecordingSlot(Mutex<Recording>)
);

/// Where a session's history is written as it is recorded.
#[derive(Default)]
pub struct Recording {
    on: bool,
    /// The database this session's content was last read from, and its state
    /// then: [`start`] continues such a file instead of writing it whole.
    loaded: Option<(PathBuf, Generation)>,
    writer: Option<HistoryWriter>,
}

fn slot(shared: &Shared) -> RecordingSlot {
    shared.tool_state.get_or_insert()
}

/// Record into the database projects this session opens or saves first.
pub fn enable(shared: &Shared) {
    slot(shared).lock().on = true;
}

/// Read the project at `path` for this session: [`super::load`], and
/// [`start`] can continue the file if it is a database.
pub fn load(shared: &Shared, path: &Path) -> Result<ProjectData, ProjectError> {
    let (data, generation) = if db::is_db_file(path) {
        db::load_with_generation(path)?
    } else {
        (super::load(path)?, None)
    };
    slot(shared).lock().loaded = generation.map(|g| (path.to_path_buf(), g));
    Ok(data)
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
    let mut recording = slot.lock();
    let loaded = recording.loaded.take().filter(|(from, _)| from == path);
    if !recording.on || !db::is_db_path(path) {
        return Ok(false);
    }
    if let Some(writer) = recording.writer.take() {
        shared.history.detach();
        writer.close()?;
    }
    let known = loaded.as_ref().map(|(_, generation)| Known {
        generation,
        history: &history,
    });
    recording.writer = Some(HistoryWriter::start(&shared.history, path, known, rest)?);
    Ok(true)
}

/// Save the session to `path`: `rest` is everything but the history (see
/// [`super::capture_engine_rest`]). The project that is recorded into needs
/// only that and what is still in the queue; any other file is written whole.
/// A database that is saved when nothing is recorded yet is recorded into
/// from then on; saving to a second file makes a copy and changes nothing
/// about the first.
pub fn save(shared: &Shared, path: &Path, rest: ProjectData) -> Result<(), ProjectError> {
    let slot = slot(shared);
    let mut recording = slot.lock();
    if let Some(writer) = recording.writer.as_ref().filter(|w| w.is_at(path)) {
        let saved = writer.save(&rest);
        if saved.is_ok() || !writer.is_stopped() {
            return saved;
        }
        // The file is not what the writer left. The history in memory is
        // whole, so the file is written again from it.
        shared.history.detach();
        recording.writer = None;
    }
    let mut whole = rest;
    whole.history = super::capture_history(shared);
    super::save(path, &whole)?;
    if recording.on && recording.writer.is_none() && db::is_db_path(path) {
        let generation = db::written_generation(path);
        let known = generation.as_ref().map(|generation| Known {
            generation,
            history: &whole.history,
        });
        match HistoryWriter::start(&shared.history, path, known, || whole.clone()) {
            Ok(writer) => recording.writer = Some(writer),
            // The save itself is done.
            Err(e) => shared.log(&e.to_string()),
        }
    }
    Ok(())
}

/// [`save`] for a session that ends: the file is closed after it.
pub fn finish(shared: &Shared, path: &Path, rest: ProjectData) -> Result<(), ProjectError> {
    slot(shared).lock().on = false;
    let saved = save(shared, path, rest);
    let stopped = stop(shared);
    saved.and(stopped)
}

/// Write what is still in the queue and close the file, if history is
/// recorded into one. After an error the file lacks the last of the history,
/// which the session still has.
pub fn stop(shared: &Shared) -> Result<(), ProjectError> {
    let writer = slot(shared).lock().writer.take();
    let Some(writer) = writer else {
        return Ok(());
    };
    shared.history.detach();
    writer.close()
}

/// How the writer is doing, while history is recorded.
pub fn stats(shared: &Shared) -> Option<Stats> {
    let slot = slot(shared);
    let recording = slot.lock();
    recording.writer.as_ref().map(HistoryWriter::stats)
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
}
