use super::super::{is_db_file, load, load_with_generation, save, wal_of};
use super::*;
use crate::net::HistEntry;

/// A directory of its own under the system temp directory, removed when the
/// test ends.
struct TestDir(PathBuf);
impl TestDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "webprobe-history-writer-test-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn file(&self) -> PathBuf {
        self.0.join("p.wpdb")
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A page of repeated words, which deflate shrinks; another for each `n`.
fn page(n: u64) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\n\r\npage {n} ")
        .into_bytes()
        .into_iter()
        .chain("<p>the quick brown fox</p>\n".repeat(100).into_bytes())
        .collect()
}

/// Item `id`: a request of its own and one of three responses.
fn item(id: u64) -> HistEntry {
    HistEntry {
        id,
        method: "GET".into(),
        host: "a.example".into(),
        port: 443,
        https: true,
        path: format!("/{id}"),
        status: "200".into(),
        req_raw: format!("GET /{id} HTTP/1.1\r\n\r\n").into(),
        resp_raw: Some(page(id % 3).into()),
        ..Default::default()
    }
}

fn start(history: &ProxyHistory, path: &Path) -> HistoryWriter {
    HistoryWriter::start(history, path, None, ProjectData::default).unwrap()
}

fn ids(path: &Path) -> Vec<u64> {
    load(path).unwrap().history.iter().map(|e| e.id).collect()
}

fn count(path: &Path, sql: &str) -> i64 {
    Connection::open(path)
        .unwrap()
        .query_row(sql, [], |r| r.get(0))
        .unwrap()
}

fn bodies(path: &Path) -> i64 {
    count(path, "SELECT count(*) FROM body")
}

/// Wait for something another thread does by itself.
fn wait_until(what: &str, done: impl Fn() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(20), "never: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_batch_writes_an_item_that_changed_once_in_its_last_form() {
    let row = |id: u64, note: &str| {
        let mut e = item(id);
        e.note = Some(note.into());
        Arc::new(e)
    };
    let said = |batch: &Batch| -> Vec<String> {
        let form = |row: &Row| format!("{} {}", row.id, row.note.as_deref().unwrap());
        batch
            .ops
            .iter()
            .map(|op| match op {
                Op::Add(row) => format!("add {}", form(row)),
                Op::Edit(row) => format!("edit {}", form(row)),
                Op::Remove(ids) => format!("remove {ids:?}"),
                Op::Restore { order, .. } => format!("restore {order:?}"),
                Op::Replace(rows) => format!("replace {}", rows.len()),
            })
            .collect()
    };
    let mut batch = Batch::default();
    batch.push(Change::Added(row(1, "a")));
    batch.push(Change::Added(row(2, "a")));
    batch.push(Change::Edited(row(1, "b")));
    batch.push(Change::Edited(row(9, "a")));
    batch.push(Change::Edited(row(9, "b")));
    batch.push(Change::Edited(row(1, "c")));
    assert_eq!(said(&batch), ["add 1 c", "add 2 a", "edit 9 b"]);
    // An edit does not move to before a removal.
    batch.push(Change::Removed(vec![2]));
    batch.push(Change::Edited(row(1, "d")));
    assert_eq!(
        said(&batch)[2..],
        ["edit 9 b", "remove [2]", "edit 1 d"].map(String::from)
    );
    // Another history: what was before it is not written at all.
    batch.push(Change::Replaced(vec![row(5, "a")]));
    batch.push(Change::Added(row(6, "a")));
    assert_eq!(said(&batch), ["replace 1", "add 6 a"]);
}

#[test]
fn items_are_in_the_file_soon_after_they_are_recorded_without_a_save() {
    let dir = TestDir::new();
    let history = ProxyHistory::default();
    history.push(item(1));
    let writer = start(&history, &dir.file());
    history.extend((2..=10).map(item));
    // Nobody asks for it: the writer commits by itself.
    let written = || count(&dir.file(), "SELECT count(*) FROM history");
    wait_until("a commit", || written() == 10);
    assert!(writer.stats().commits > 0);
    let back = load(&dir.file()).unwrap().history;
    for (entry, id) in back.iter().zip(1..) {
        assert_eq!((entry.id, entry.path.clone()), (id, format!("/{id}")));
        assert_eq!(entry.request, item(id).req_raw);
        assert_eq!(entry.response, item(id).resp_raw);
    }
    assert_eq!(back.len(), 10);
    // Ten requests and three responses.
    assert_eq!(bodies(&dir.file()), 13);
}

#[test]
fn many_items_at_once_keep_their_order_and_share_their_bodies() {
    let dir = TestDir::new();
    let history = ProxyHistory::default();
    let writer = start(&history, &dir.file());
    // More than one commit takes, and enough for the parallel path. Rows
    // are not always recorded in the order of their numbers.
    let mut order: Vec<u64> = (1..=BATCH_CHANGES as u64 + 500).collect();
    order.swap(10, 12);
    history.extend(order.iter().copied().map(item));
    writer.flush().unwrap();
    assert_eq!(ids(&dir.file()), order);
    assert_eq!(bodies(&dir.file()), order.len() as i64 + 3);
}

#[test]
fn edits_removals_and_an_undo_reach_the_file() {
    let dir = TestDir::new();
    let path = dir.file();
    let history = ProxyHistory::default();
    let writer = start(&history, &path);
    let mut pending = item(2);
    pending.resp_raw = None;
    history.push(item(1));
    history.push(pending);
    history.push(item(3));
    writer.flush().unwrap();
    assert!(load(&path).unwrap().history[1].response.is_none());
    // Later: the response, a note, a highlight, an IP address.
    history.update(2, |e| e.resp_raw = item(2).resp_raw);
    history.update(1, |e| e.note = Some("seen".into()));
    history.update_where(|e| e.id == 3, |e| e.highlight = Some(4));
    history.fill_ip("a.example", "192.0.2.1");
    writer.flush().unwrap();
    let back = load(&path).unwrap().history;
    assert_eq!(back[1].response, item(2).resp_raw);
    assert_eq!(back[0].note.as_deref(), Some("seen"));
    assert_eq!(back[2].highlight, Some(4));
    assert!(back.iter().all(|e| e.ip == "192.0.2.1"));
    // A removal, and its undo after more traffic.
    let gone = history.remove_where(|e| e.id == 2);
    history.push(item(4));
    writer.flush().unwrap();
    assert_eq!(ids(&path), [1, 3, 4]);
    history.restore(gone);
    history.push(item(5));
    writer.flush().unwrap();
    assert_eq!(ids(&path), [1, 2, 3, 4, 5]);
    // Another history altogether, then none.
    history.replace_all([item(8), item(9)]);
    history.push(item(10));
    writer.flush().unwrap();
    assert_eq!(ids(&path), [8, 9, 10]);
    history.clear();
    writer.flush().unwrap();
    assert!(ids(&path).is_empty());
    assert_eq!(bodies(&path), 0);
}

#[test]
fn a_closed_project_is_one_file_without_unused_bodies() {
    let dir = TestDir::new();
    let path = dir.file();
    let history = ProxyHistory::default();
    let writer = start(&history, &path);
    history.extend((1..=6).map(item));
    writer.flush().unwrap();
    assert!(wal_of(&path).unwrap().exists());
    assert!(is_recorded(&path) && is_db_file(&path));
    // Items 1 and 4 have one response between them, which goes with the
    // second of the two.
    history.retain(|e| e.id != 1 && e.id != 4);
    // Not flushed: closing does that.
    history.push(item(9));
    history.detach();
    writer.close().unwrap();
    let left: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|f| f.unwrap().file_name())
        .collect();
    assert_eq!(left, ["p.wpdb"], "one file");
    assert!(!is_recorded(&path));
    let copy = dir.0.join("copy.wpdb");
    std::fs::copy(&path, &copy).unwrap();
    assert_eq!(ids(&copy), [2, 3, 5, 6, 9]);
    // Five requests; the responses of 2 and 5, and of 3, 6 and 9.
    assert_eq!(bodies(&copy), 7);
    assert_eq!(
        count(&copy, "SELECT count(*) FROM meta WHERE key = 'unswept'"),
        0
    );
    let mode: String = Connection::open(&copy)
        .unwrap()
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
}

/// What a killed process leaves is the file and its `-wal` as they are at
/// that moment, the end of the `-wal` perhaps half written. So: copy both
/// while the writer is at work and cut the `-wal` at many places.
#[test]
fn a_kill_at_any_point_leaves_a_file_with_whole_items_in_order() {
    let dir = TestDir::new();
    let path = dir.file();
    let history = ProxyHistory::default();
    let writer = start(&history, &path);
    for from in [1, 11, 21, 31] {
        history.extend((from..from + 10).map(item));
        writer.flush().unwrap();
    }
    let file = std::fs::read(&path).unwrap();
    let wal = std::fs::read(wal_of(&path).unwrap()).unwrap();
    let killed = dir.0.join("killed.wpdb");
    let killed_wal = dir.0.join("killed.wpdb-wal");
    let mut seen = Vec::new();
    let step = wal.len() / 60 + 1;
    for cut in (0..wal.len()).step_by(step).chain([wal.len()]) {
        std::fs::write(&killed, &file).unwrap();
        std::fs::write(&killed_wal, &wal[..cut]).unwrap();
        // An error here is a missing or damaged body.
        let back = load(&killed).unwrap().history;
        for (entry, id) in back.iter().zip(1..) {
            assert_eq!(entry.id, id, "cut at {cut}");
            assert_eq!(entry.request, item(id).req_raw);
            assert_eq!(entry.response, item(id).resp_raw);
        }
        assert!(!killed_wal.exists(), "opening it made it one file again");
        seen.push(back.len());
    }
    // Never fewer for a longer file, and all of them when nothing was cut.
    assert!(seen.is_sorted(), "{seen:?}");
    assert_eq!((seen[0], seen[seen.len() - 1]), (0, 40));
    // The next session goes on from there.
    let next = ProxyHistory::default();
    let (data, generation) = load_with_generation(&killed).unwrap();
    next.replace_all(data.history.iter().map(ProjectHistory::to_entry));
    let known = Known {
        generation: generation.as_ref().unwrap(),
        history: &data.history,
    };
    let again =
        HistoryWriter::start(&next, &killed, Some(known), || panic!("not written whole")).unwrap();
    next.push(item(41));
    again.close().unwrap();
    assert_eq!(ids(&killed), (1..=41).collect::<Vec<_>>());
}

#[test]
fn a_disk_that_hangs_does_not_hold_up_recording_and_nothing_is_lost() {
    let dir = TestDir::new();
    let path = dir.file();
    let history = Arc::new(ProxyHistory::default());
    let writer = start(&history, &path);
    writer.pause(true);
    let total = QUEUE_CHANGES as u64 + 100;
    // On a thread of its own, so a recorder that waits fails the test
    // instead of hanging it.
    let (done, recorded) = sync_channel(1);
    let pushing = history.clone();
    let pusher = std::thread::spawn(move || {
        for id in 1..=total {
            pushing.push(item(id));
        }
        pushing.update(1, |e| e.note = Some("n".into()));
        let _ = done.send(());
    });
    recorded
        .recv_timeout(Duration::from_secs(60))
        .expect("recording does not wait for the writer");
    pusher.join().unwrap();
    let stats = writer.stats();
    assert_eq!(stats.recorded, total + 1);
    assert_eq!(stats.late, 101, "past the bound is counted");
    assert_eq!(stats.most_waiting as u64, total + 1);
    assert_eq!(count(&path, "SELECT count(*) FROM history"), 0);
    writer.pause(false);
    writer.flush().unwrap();
    let back = load(&path).unwrap().history;
    assert!(back.iter().map(|e| e.id).eq(1..=total));
    assert_eq!(back[0].note.as_deref(), Some("n"));
}

#[test]
fn a_failed_commit_is_tried_again_and_loses_nothing() {
    let dir = TestDir::new();
    let path = dir.file();
    let history = ProxyHistory::default();
    let writer = start(&history, &path);
    let other = Connection::open(&path).unwrap();
    other
        .execute_batch("ALTER TABLE history RENAME TO away")
        .unwrap();
    history.push(item(1));
    assert!(writer.flush().is_err());
    assert!(!writer.is_stopped());
    history.push(item(2));
    assert!(writer.save(&ProjectData::default()).is_err());
    other
        .execute_batch("ALTER TABLE away RENAME TO history")
        .unwrap();
    drop(other);
    writer.flush().unwrap();
    assert!(writer.stats().failures >= 2);
    assert_eq!(ids(&path), [1, 2]);
}

fn issue(n: u64) -> crate::project::ProjectIssue {
    serde_json::from_value(serde_json::json!({
        "id": n,
        "severity": "High",
        "name": format!("Issue {n}"),
        "host": "a.example",
        "path": "/",
        "detail": "",
    }))
    .expect("an issue with the required fields")
}

#[test]
fn a_save_writes_the_rest_and_only_the_history_that_is_new() {
    let dir = TestDir::new();
    let path = dir.file();
    let history = ProxyHistory::default();
    history.extend((1..=50).map(item));
    let writer = start(&history, &path);
    // The triggers count every history row that is written from here on.
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE touched(what TEXT NOT NULL);
             CREATE TRIGGER history_in AFTER INSERT ON history
                 BEGIN INSERT INTO touched VALUES ('history'); END;
             CREATE TRIGGER history_edit AFTER UPDATE ON history
                 BEGIN INSERT INTO touched VALUES ('history'); END;
             CREATE TRIGGER history_out AFTER DELETE ON history
                 BEGIN INSERT INTO touched VALUES ('history'); END;
             CREATE TRIGGER section_in AFTER INSERT ON section_rows
                 BEGIN INSERT INTO touched VALUES ('section'); END;
             CREATE TRIGGER section_out AFTER DELETE ON section_rows
                 BEGIN INSERT INTO touched VALUES ('section'); END;",
        )
        .unwrap();
    let touched = |what: &str| {
        count(
            &path,
            &format!("SELECT count(*) FROM touched WHERE what = '{what}'"),
        )
    };
    let mut rest = ProjectData {
        listener_port: 9191,
        issues: (1..=5).map(issue).collect(),
        ..Default::default()
    };
    history.push(item(51));
    writer.save(&rest).unwrap();
    assert_eq!((touched("history"), touched("section")), (1, 5));
    let back = load(&path).unwrap();
    assert_eq!((back.history.len(), back.issues.len()), (51, 5));
    assert_eq!(back.listener_port, 9191);
    // Nothing new.
    writer.save(&rest).unwrap();
    assert_eq!((touched("history"), touched("section")), (1, 5));
    // One issue more, one renamed, one gone: two rows in, two out.
    rest.issues.push(issue(6));
    rest.issues[1].name = "Renamed".into();
    rest.issues.remove(0);
    writer.save(&rest).unwrap();
    assert_eq!((touched("history"), touched("section")), (1, 9));
    let names: Vec<String> = load(&path)
        .unwrap()
        .issues
        .into_iter()
        .map(|i| i.name)
        .collect();
    assert_eq!(
        names,
        ["Renamed", "Issue 3", "Issue 4", "Issue 5", "Issue 6"]
    );
}

#[test]
fn a_file_that_is_as_it_was_read_is_continued_and_any_other_is_written_whole() {
    let dir = TestDir::new();
    let path = dir.file();
    let project = ProjectData {
        listener_port: 9191,
        history: (1..=5)
            .map(|id| ProjectHistory::from_entry(&item(id)))
            .collect(),
        ..Default::default()
    };
    save(&path, &project, false).unwrap();
    let (data, generation) = load_with_generation(&path).unwrap();
    let generation = generation.unwrap();
    let known = || {
        Some(Known {
            generation: &generation,
            history: &data.history,
        })
    };
    let history = ProxyHistory::default();
    history.replace_all(data.history.iter().map(ProjectHistory::to_entry));
    // Changed between the opening and the start of the recording.
    history.update(2, |e| e.note = Some("n".into()));
    history.push(item(6));
    let writer =
        HistoryWriter::start(&history, &path, known(), || panic!("not written whole")).unwrap();
    let back = load(&path).unwrap();
    assert_eq!(back.history.len(), 6);
    assert_eq!(back.history[1].note.as_deref(), Some("n"));
    assert_eq!(back.listener_port, 9191);
    history.detach();
    writer.close().unwrap();
    // The recording left another generation, so what was read before it is
    // no longer what the file holds.
    history.push(item(7));
    let writer = HistoryWriter::start(&history, &path, known(), || ProjectData {
        listener_port: 9292,
        ..Default::default()
    })
    .unwrap();
    let back = load(&path).unwrap();
    assert_eq!((back.history.len(), back.listener_port), (7, 9292));
    drop(writer);
    assert!(!wal_of(&path).unwrap().exists(), "dropping it closes it");
}

#[test]
fn a_writer_stops_when_someone_else_wrote_the_file_or_it_is_gone() {
    let dir = TestDir::new();
    let path = dir.file();
    let history = ProxyHistory::default();
    let writer = start(&history, &path);
    history.push(item(1));
    writer.flush().unwrap();
    Connection::open(&path)
        .unwrap()
        .execute("UPDATE meta SET value = x'00' WHERE key = 'generation'", [])
        .unwrap();
    history.push(item(2));
    assert!(matches!(
        writer.flush(),
        Err(ProjectError::Recording { .. })
    ));
    assert!(writer.is_stopped());
    history.detach();
    drop(writer);
    assert_eq!(ids(&path), [1], "nothing was added to it");

    // A whole save of the file in this process ends a recording as well.
    let writer = start(&history, &path);
    assert_eq!(ids(&path), [1, 2]);
    save(&path, &ProjectData::default(), false).unwrap();
    assert!(writer.is_stopped() && !is_recorded(&path));
    assert!(ids(&path).is_empty());
    history.detach();
    drop(writer);

    // Windows does not let an open file be removed.
    if cfg!(unix) {
        let writer = start(&history, &path);
        std::fs::remove_file(&path).unwrap();
        history.push(item(3));
        assert!(writer.flush().is_err() && writer.is_stopped());
        history.detach();
        drop(writer);
        // The history in memory is whole.
        drop(start(&history, &path));
        assert_eq!(ids(&path), [1, 2, 3]);
    }
}

#[test]
fn items_with_the_same_number_are_left_to_a_whole_save() {
    let dir = TestDir::new();
    let path = dir.file();
    let history = ProxyHistory::default();
    let writer = start(&history, &path);
    history.push(item(3));
    history.push(item(3));
    assert!(writer.flush().is_err() && writer.is_stopped());
    history.detach();
    drop(writer);
    let refused = HistoryWriter::start(&history, &path, None, ProjectData::default);
    assert!(matches!(refused, Err(ProjectError::Recording { .. })));
    // The history is free for another try.
    history.clear();
    drop(start(&history, &path));
}
