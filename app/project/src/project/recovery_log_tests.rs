use super::*;
use crate::project;
use crate::project::db::formats::{Begin, format_3, in_both_formats, newest};

in_both_formats! {
    a_save_ends_the_log_before_it_and_a_clean_end_leaves_one_file
    a_log_applied_to_an_index_is_in_the_save_that_deletes_it
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        // Its own also for a test that runs twice at a time.
        let own = rand::random::<u32>();
        let dir = std::env::temp_dir().join(format!("wp-recovery-{name}-{own:08x}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn row(id: u64) -> HistEntry {
    HistEntry {
        id,
        host: "app.test".into(),
        path: format!("/{id}"),
        req_raw: format!("GET /{id} HTTP/1.1\r\nHost: app.test\r\n\r\n")
            .into_bytes()
            .into(),
        // Not text, and long enough for the body store.
        resp_raw: Some(
            [
                &b"HTTP/1.1 200 OK\r\n\r\n\xff\xfe"[..],
                &vec![id as u8; 9000],
            ]
            .concat()
            .into(),
        ),
        ..Default::default()
    }
}

fn message(id: u64, socket: u64) -> WsEntry {
    WsEntry {
        id,
        ts: 1,
        host: "app.test".into(),
        direction: "client -> server".into(),
        opcode: "binary".into(),
        payload: vec![0xff, id as u8].into(),
        socket,
    }
}

fn capture(shared: &Shared) -> ProjectData {
    project::capture_engine_over(shared, ProjectData::default())
}

/// Save the session, as the callers do.
fn save(shared: &Shared, path: &Path) {
    let mark = mark(shared, path);
    if let Some(mark) = &mark {
        mark.written().wait();
    }
    project::save(path, &capture(shared)).unwrap();
    if let Some(mark) = mark {
        mark.saved();
    }
}

fn ids(data: &ProjectData) -> Vec<u64> {
    data.history.iter().map(|h| h.id).collect()
}

/// `stop` leaves what a killed process leaves: nothing is saved or deleted.
#[test]
fn a_killed_session_comes_back_as_it_was() {
    let kinds: [(&str, Begin); 3] = [("p.json", newest), ("p.wpdb", newest), ("p.wpdb", format_3)];
    for (name, begin) in kinds {
        let dir = Dir::new(name);
        let path = dir.0.join(name);
        begin(&path);
        let shared = Shared::in_memory();
        shared.history.extend([row(1), row(2), row(3)]);
        project::save(&path, &capture(&shared)).unwrap();
        let known = Known {
            history: 2,
            ..Default::default()
        };
        // Row 3 is one the project file is said not to have.
        start(&shared, &path, known).unwrap();
        shared.history.push(row(4));
        shared.history.extend([row(5), row(6)]);
        shared.history.update(1, |e| e.note = Some("seen".into()));
        shared.history.update(6, |e| {
            e.orig_req = Some(b"GET /old HTTP/1.1\r\n\r\n".to_vec().into());
        });
        shared.history.remove_where(|e| e.id == 2 || e.id == 5);
        shared.crawl.items.push(row(9));
        shared.ws.history.push(message(1, 0));
        stop(&shared);
        // No longer followed.
        shared.history.push(row(7));

        // A session takes a database from its index; the log goes over that.
        for read in [project::load, project::open] {
            let back = read(&path).unwrap();
            assert_eq!(ids(&back), [1, 3, 4, 6]);
            assert_eq!(back.recovered, 4, "4 and 6, the crawl item, the message");
            assert!(notice(&back).unwrap().contains("4 items"));
            let rows: Vec<HistEntry> = back.history.iter().map(|h| h.to_entry()).collect();
            assert_eq!(rows[0].note.as_deref(), Some("seen"));
            assert_eq!(rows[2].req_raw[..], row(4).req_raw[..]);
            assert_eq!(rows[2].resp_raw.as_deref(), row(4).resp_raw.as_deref());
            assert_eq!(
                rows[3].orig_req.as_deref(),
                Some(&b"GET /old HTTP/1.1\r\n\r\n"[..])
            );
            assert_eq!(back.crawl_items[0].id, 9);
            assert_eq!(back.websockets[0].to_entry(), message(1, 0));
        }
        // Loading changes nothing: a second crash loses nothing either.
        assert_eq!(ids(&project::load(&path).unwrap()), [1, 3, 4, 6]);
    }
}

fn a_save_ends_the_log_before_it_and_a_clean_end_leaves_one_file(begin: Begin) {
    let dir = Dir::new("save");
    let path = dir.0.join("p.wpdb");
    begin(&path);
    let shared = Shared::in_memory();
    start(&shared, &path, Known::default()).unwrap();
    assert!(
        mark(&shared, &dir.0.join("copy.json")).is_none(),
        "another file"
    );
    shared.history.push(row(1));
    let failed = mark(&shared, &path).unwrap();
    shared.history.push(row(2));
    drop(failed);
    save(&shared, &path);
    shared.history.push(row(3));
    stop(&shared);
    assert_eq!(dir.names(), [".p.wpdb.recovery-3", "p.wpdb"]);
    let back = project::load(&path).unwrap();
    assert_eq!((ids(&back), back.recovered), (vec![1, 2, 3], 1));

    // The next session: its own files come after, and its save covers both.
    let next = Shared::in_memory();
    crate::ext_calls::open_project_identity(&next, "p.wpdb", Some(&back.project_id));
    next.history
        .replace_all(back.history.iter().map(|h| h.to_entry()));
    start(&next, &path, Known::of(&back)).unwrap();
    next.history.push(row(4));
    save(&next, &path);
    next.history.push(row(5));
    finish(&next);
    assert_eq!(dir.names(), ["p.wpdb"]);
    let back = project::load(&path).unwrap();
    assert_eq!((ids(&back), back.recovered), (vec![1, 2, 3, 4], 0));
}

/// The process was killed after the save was done and before the log it
/// covers was deleted.
#[test]
fn a_log_older_than_the_save_changes_nothing() {
    let dir = Dir::new("older");
    let path = dir.0.join("p.json");
    let shared = Shared::in_memory();
    start(&shared, &path, Known::default()).unwrap();
    shared.history.extend([row(1), row(2), row(3)]);
    shared.history.update(1, |e| e.note = Some("a".into()));
    shared.history.remove_where(|e| e.id == 2);
    stop(&shared);
    project::save(&path, &capture(&shared)).unwrap();
    let back = project::load(&path).unwrap();
    assert_eq!((ids(&back), back.recovered), (vec![1, 3], 0));
    assert_eq!(back.history[0].note.as_deref(), Some("a"));
}

/// #2003: an old file that cannot be deleted keeps the ones after it, or the
/// next load would put its rows over the newer ones of the project.
#[test]
fn a_log_file_that_cannot_be_deleted_keeps_the_ones_after_it() {
    let dir = Dir::new("stuck");
    let path = dir.0.join("p.json");
    // Not a file, so deleting it as one fails everywhere.
    let stuck = dir.0.join(".p.json.recovery-1");
    std::fs::create_dir(&stuck).unwrap();
    let shared = Shared::in_memory();
    start(&shared, &path, Known::default()).unwrap();
    shared.history.push(row(1));
    save(&shared, &path);
    shared.history.update(1, |e| e.note = Some("new".into()));
    save(&shared, &path);
    stop(&shared);
    let log = |n: u64| format!(".p.json.recovery-{n}");
    assert_eq!(dir.names(), [log(1), log(2), log(3), "p.json".into()]);
    let back = project::load(&path).unwrap();
    assert_eq!(back.history[0].note.as_deref(), Some("new"));

    std::fs::remove_dir(&stuck).unwrap();
    delete(&path, u64::MAX, &crate::ext_calls::project_id(&shared));
    assert_eq!(dir.names(), ["p.json"]);
}

/// #2003: a save that waited for its mark is not newer than the log.
#[test]
fn the_log_is_written_up_to_a_mark_that_was_waited_for() {
    let dir = Dir::new("written");
    let path = dir.0.join("p.json");
    let shared = Shared::in_memory();
    start(&shared, &path, Known::default()).unwrap();
    for id in 1..=20 {
        shared.history.push(row(id));
        mark(&shared, &path).unwrap().written().wait();
        assert_eq!(files(&path).last().map(|(n, _)| *n), Some(id));
    }
    // A log that has ended keeps nobody waiting.
    let late = mark(&shared, &path).unwrap();
    stop(&shared);
    late.written().wait();
}

#[test]
fn a_session_killed_before_its_first_save_is_recovered() {
    let dir = Dir::new("first");
    let path = dir.0.join("p.wpdb");
    assert!(project::load(&path).is_err());
    let shared = Shared::in_memory();
    start(&shared, &path, Known::default()).unwrap();
    // A clear starts the ids anew.
    shared.history.extend([row(1), row(2)]);
    shared.history.clear();
    shared.history.push(row(1));
    stop(&shared);
    assert!(exists(&path) && !path.exists());
    let back = project::load(&path).unwrap();
    assert_eq!((ids(&back), back.recovered), (vec![1], 1));
    assert_eq!(back.project_id, crate::ext_calls::project_id(&shared));
}

#[test]
fn a_torn_end_costs_only_the_record_it_is_in() {
    let dir = Dir::new("torn");
    let path = dir.0.join("p.json");
    let shared = Shared::in_memory();
    start(&shared, &path, Known::default()).unwrap();
    shared.history.extend([row(1), row(2), row(3)]);
    stop(&shared);
    let (_, log) = files(&path).pop().unwrap();
    let whole = std::fs::read(&log).unwrap();
    std::fs::write(&log, &whole[..whole.len() - 100]).unwrap();
    assert_eq!(ids(&project::load(&path).unwrap()), [1, 2]);
    // A damaged byte is found, and a damaged length asks for no memory.
    let mut damaged = whole.clone();
    let middle = whole.len() / 2;
    damaged[middle] ^= 1;
    std::fs::write(&log, &damaged).unwrap();
    assert_eq!(ids(&project::load(&path).unwrap()), [1]);
    let at = MAGIC.len() + 4 + crate::ext_calls::project_id(&shared).len() + 9 + 1;
    damaged[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    std::fs::write(&log, &damaged).unwrap();
    assert!(ids(&project::load(&path).unwrap()).is_empty());
}

#[test]
fn a_log_in_use_or_of_another_project_is_left_alone() {
    let dir = Dir::new("other");
    let path = dir.0.join("p.json");
    let shared = Shared::in_memory();
    project::save(&path, &capture(&shared)).unwrap();
    start(&shared, &path, Known::default()).unwrap();
    shared.history.push(row(1));
    // Written: the mark goes through the same queue.
    save(&shared, &path);
    shared.history.push(row(2));
    let second = Shared::in_memory();
    let mut wait = 0;
    while files(&path).last().is_none_or(|(n, _)| *n < 2) && wait < 500 {
        wait += 1;
        let _ = std::sync::mpsc::channel::<()>()
            .1
            .recv_timeout(Duration::from_millis(10));
    }
    assert_eq!(ids(&project::load(&path).unwrap()), [1], "as saved");
    assert!(matches!(
        start(&second, &path, Known::default()),
        Err(RecoveryError::InUse(_))
    ));
    stop(&shared);

    // Another project took the file's place.
    let other = Shared::in_memory();
    other.history.push(row(8));
    project::save(&path, &capture(&other)).unwrap();
    assert_eq!(ids(&project::load(&path).unwrap()), [8]);
    start(&other, &path, Known::default()).unwrap();
    save(&other, &path);
    finish(&other);
    assert_eq!(dir.names(), [".p.json.recovery-2", "p.json"], "kept");
    // It goes with its own project.
    rename(&path, &dir.0.join("q.json"));
    assert_eq!(dir.names(), [".q.json.recovery-2", "p.json"]);
}

/// Opening a project numbers its connections anew, so before the first save
/// the log's connection 5 is not the file's connection 5.
#[test]
fn a_new_connection_is_not_taken_for_one_in_the_file() {
    let dir = Dir::new("ws");
    let path = dir.0.join("p.json");
    let before = Shared::in_memory();
    before.ws.history.push(message(1, 2));
    before.ws.history.push(message(2, 5));
    project::save(&path, &capture(&before)).unwrap();

    let data = project::load(&path).unwrap();
    let shared = Shared::in_memory();
    crate::ext_calls::open_project_identity(&shared, "p.json", Some(&data.project_id));
    let rows = data.websockets.iter().map(|w| w.to_entry()).collect();
    shared.ws.replace_history_with(rows, &[]);
    let known = Known::of(&data);
    start(&shared, &path, known).unwrap();
    // Which rows share a connection.
    let sockets = |data: &ProjectData| -> Vec<usize> {
        let of: Vec<u64> = data.websockets.iter().map(|w| w.socket).collect();
        let first = |s: &u64| of.iter().position(|o| o == s).unwrap();
        of.iter().map(first).collect()
    };
    shared.ws.history.push(message(3, 5));
    stop(&shared);
    assert_eq!(sockets(&project::load(&path).unwrap()), [0, 1, 2]);

    // Once this session has saved, the numbers are its own: a connection
    // goes on across the save.
    start(&shared, &path, known).unwrap();
    save(&shared, &path);
    shared.ws.history.push(message(4, 5));
    stop(&shared);
    assert_eq!(sockets(&project::load(&path).unwrap()), [0, 1, 2, 2]);
}

/// A save made with no log running deletes what an earlier session left,
/// because that was loaded with the project. So it is of a project opened
/// from its index too: the log's rows are in the session before any save.
fn a_log_applied_to_an_index_is_in_the_save_that_deletes_it(begin: Begin) {
    let dir = Dir::new("unlogged");
    let path = dir.0.join("p.wpdb");
    begin(&path);
    let killed = Shared::in_memory();
    crate::ext_calls::open_project_identity(&killed, "p.wpdb", None);
    let id = crate::ext_calls::project_id(&killed);
    let captured = |shared: &Shared| ProjectData {
        project_id: id.clone(),
        ..project::capture_engine(shared)
    };
    killed.history.extend([row(1), row(2), row(3)]);
    project::save(&path, &captured(&killed)).unwrap();
    let known = Known {
        history: 3,
        ..Default::default()
    };
    start(&killed, &path, known).unwrap();
    killed.history.push(row(4));
    killed.history.update(1, |e| e.note = Some("logged".into()));
    killed.history.remove_where(|e| e.id == 2);
    stop(&killed);
    killed.history.clear();

    let data = project::open(&path).unwrap();
    let session = Shared::in_memory();
    session
        .history
        .replace_with(project::prepare_history(&data));
    let third = session.history.get(3).unwrap();
    assert!(third.req_raw.filed_as().is_some(), "from the index");
    assert_eq!(session.history.len(), 3);
    project::save(&path, &captured(&session)).unwrap();
    saved_unlogged(&session, &path, &id);
    assert!(files(&path).is_empty(), "the log is gone");
    for read in [project::load, project::open] {
        let back = read(&path).unwrap();
        assert_eq!((ids(&back), back.recovered), (vec![1, 3, 4], 0));
        assert_eq!(back.history[0].note.as_deref(), Some("logged"));
        assert_eq!(back.history[2].request, row(4).req_raw);
        assert_eq!(back.history[2].response, row(4).resp_raw);
    }
}

/// #1782: the log belongs to the file that was replaced. Kept, it would mix
/// the old copy's rows into the save, since both have the same project id.
#[test]
fn a_save_over_a_copy_of_the_project_never_opened_here_deletes_the_copys_log() {
    for name in ["copy.json", "copy.wpdb"] {
        let dir = Dir::new("copy");
        let path = dir.0.join(name);
        let killed = Shared::in_memory();
        crate::ext_calls::open_project_identity(&killed, "p.wpdb", None);
        let id = crate::ext_calls::project_id(&killed);
        let captured = |shared: &Shared| ProjectData {
            project_id: id.clone(),
            ..project::capture_engine(shared)
        };
        killed.history.push(row(1));
        project::save(&path, &captured(&killed)).unwrap();
        let known = Known {
            history: 1,
            ..Default::default()
        };
        start(&killed, &path, known).unwrap();
        killed.history.push(row(2));
        stop(&killed);
        assert!(exists(&path), "the copy's session left a log");

        let session = Shared::in_memory();
        session.history.push(row(7));
        project::save(&path, &captured(&session)).unwrap();
        saved_unlogged(&session, &path, &id);
        assert!(files(&path).is_empty(), "the log is gone");
        let back = project::load(&path).unwrap();
        assert_eq!((ids(&back), back.recovered), (vec![7], 0));
    }
}

/// How long the files of the log beside `project` are. Asked for, not read:
/// Windows lets nobody read a file that the running log holds locked.
fn log_bytes(project: &Path) -> usize {
    let files = files(project);
    files
        .iter()
        .map(|(_, f)| std::fs::metadata(f).unwrap().len() as usize)
        .sum()
}

#[test]
fn what_waited_while_the_writer_was_busy_is_not_kept_waiting_again() {
    let now = Instant::now();
    assert_eq!(gather_left(now, now), GATHER);
    assert_eq!(gather_left(now, now + GATHER / 2), GATHER / 2);
    assert_eq!(gather_left(now, now + GATHER), Duration::ZERO);
    assert_eq!(gather_left(now, now + BOUND), Duration::ZERO);
    // Handed over while the writer was at the batch before: taken at once,
    // with what came after it.
    let queue = Queue::default();
    let long_ago = now.checked_sub(BOUND).unwrap_or(now);
    queue.ops.lock().push(Timed {
        at: long_ago,
        counted: true,
        op: Op::Saved(0),
    });
    queue.push(Op::Saved(1));
    let taken = queue.take();
    assert_eq!(taken.len(), 2);
    assert_eq!(taken[0].at, long_ago);
    assert!(queue.ops.lock().is_empty());
}

#[test]
fn only_new_traffic_is_counted_as_waiting() {
    let dir = Dir::new("counted");
    let path = dir.0.join("p.wpdb");
    let shared = Shared::in_memory();
    // A session with rows a log is begun for, and a project opened in it:
    // many rows at once, which were not just recorded.
    (1..=3).for_each(|id| shared.push_history(row(id)));
    start(&shared, &path, Known::default()).unwrap();
    shared.history.replace_all((4..=6).map(row));
    mark(&shared, &path).unwrap().written().wait();
    let counted = stats(&shared).unwrap();
    assert!(
        counted.writes >= 1 && counted.bytes > 6 * 9000,
        "{counted:?}"
    );
    assert_eq!(counted.longest_wait, Duration::ZERO);
    // An exchange recorded now is.
    shared.push_history(row(7));
    mark(&shared, &path).unwrap().written().wait();
    assert!(stats(&shared).unwrap().longest_wait > Duration::ZERO);
    stop(&shared);
    assert_eq!(ids(&project::load(&path).unwrap()), [4, 5, 6, 7]);
}

#[test]
fn the_log_counts_what_it_wrote() {
    let dir = Dir::new("counts");
    let path = dir.0.join("p.wpdb");
    let shared = Shared::in_memory();
    assert_eq!(stats(&shared), None);
    start(&shared, &path, Known::default()).unwrap();
    assert_eq!(stats(&shared), Some(Stats::default()));
    (1..=3).for_each(|id| shared.push_history(row(id)));
    // A mark is passed when everything before it is in the file.
    mark(&shared, &path).unwrap().written().wait();
    let counted = stats(&shared).unwrap();
    assert!(counted.writes >= 1, "{counted:?}");
    assert!(counted.bytes > 3 * 9000, "{counted:?}");
    // The file has its head besides.
    let in_file = log_bytes(&path) as u64;
    assert!(
        counted.bytes < in_file && in_file < counted.bytes + 200,
        "{counted:?} of {in_file}"
    );
    assert!(counted.longest_wait > Duration::ZERO, "{counted:?}");
    stop(&shared);
    assert_eq!(stats(&shared), None);
}

#[test]
fn a_write_later_than_the_bound_is_counted_and_said_once() {
    let dir = Dir::new("late");
    let shared = Shared::in_memory();
    let queue = Arc::new(Queue::default());
    let mut writer = Writer {
        project: dir.0.join("p.wpdb"),
        id: String::new(),
        shared: Arc::downgrade(&shared),
        queue: queue.clone(),
        first: 1,
        number: 1,
        saved: false,
        file: None,
        failed: false,
        buf: Vec::new(),
        since: None,
        last_write: Instant::now(),
        told_late: None,
    };
    let said = || {
        let events = shared.events.lock();
        events
            .iter()
            .filter(|e| e.contains("recovery log is behind"))
            .count()
    };
    let late = || queue.counts.late.load(Ordering::Relaxed);
    // A write to the file is counted. This one says nothing of how long it
    // took: it makes the folder and the file, and on a busy machine that
    // alone has taken longer than the bound (#2294).
    record(&mut writer.buf, SAVED, |_| {});
    writer.since = None;
    writer.flush();
    assert_eq!((late(), said()), (0, 0));
    assert_eq!(queue.counts.writes.load(Ordering::Relaxed), 1);
    // In time: counted as a write, and nothing is said. The count is taken
    // without the disk between the clock's two readings, so the speed of
    // the machine's disk cannot make this write a late one.
    record(&mut writer.buf, SAVED, |_| {});
    writer.since = Some(Instant::now());
    writer.written();
    assert_eq!((late(), said()), (0, 0));
    assert_eq!(queue.counts.writes.load(Ordering::Relaxed), 2);
    // Its oldest change was handed over longer ago than the bound.
    let Some(long_ago) = Instant::now().checked_sub(BOUND * 3) else {
        // A machine that has been up for less than that.
        return;
    };
    for count in 1..=2 {
        record(&mut writer.buf, SAVED, |_| {});
        writer.since = Some(long_ago);
        writer.flush();
        assert_eq!((late(), said()), (count, 1));
    }
    let waited = queue.counts.longest_wait_micros.load(Ordering::Relaxed);
    assert!(Duration::from_micros(waited) >= BOUND * 3);
    // A write with nothing to write is none.
    writer.since = Some(long_ago);
    writer.flush();
    assert_eq!((late(), writer.since), (2, None));
}
