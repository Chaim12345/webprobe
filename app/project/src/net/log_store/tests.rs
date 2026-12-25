// Tests of `net::log_store::tests` that open a project file.

use super::*;
use crate::net::{HistEntry, Shared};

fn item(id: u64, path: &str) -> HistEntry {
    HistEntry {
        id,
        ts: id * 10,
        method: "GET".into(),
        host: "example.com".into(),
        port: 80,
        path: path.into(),
        status: "200".into(),
        item_uuid: Some(format!("uuid-{id}")),
        req_raw: b"GET / HTTP/1.1\r\n\r\n".to_vec().into(),
        resp_raw: Some(
            b"HTTP/1.1 200 OK\r\nContent-Type: Application/JSON; charset=utf-8\r\n\r\n{}"
                .to_vec()
                .into(),
        ),
        extension: "bin".into(),
        ..Default::default()
    }
}

/// The Logger lists the items of an opened project without reading their
/// messages, a million of which would be read in the frames after it.
#[test]
fn the_items_of_an_opened_project_are_listed_without_their_messages() {
    let name = format!(
        "wp-logger-{}-{:016x}.wpdb",
        std::process::id(),
        rand::random::<u64>()
    );
    let path = std::env::temp_dir().join(name);
    let saved = Shared::in_memory();
    saved.history.extend((1..=5).map(|id| item(id, "/p")));
    let length = saved.history.get(1).unwrap().resp_raw.unwrap().len();
    crate::project::save(&path, &crate::project::capture_engine(&saved)).unwrap();
    let data = crate::project::open(&path).unwrap();
    let shared = Shared::in_memory();
    let ready = crate::project::prepare_history(&data);
    shared.history.replace_with(ready);
    // A term none of them has: it is for traffic as it comes in.
    log_store(&shared).lock().logger.capture.by_search.term = "nowhere".into();
    #[cfg(debug_assertions)]
    let reads = crate::project::db::reads_here();
    while sync_logger_for_a_frame(&shared) {}
    #[cfg(debug_assertions)]
    assert_eq!(crate::project::db::reads_here(), reads);
    let rows = logger_rows(&shared);
    assert_eq!(rows.len(), 5);
    let row = &rows[0];
    assert_eq!(
        (row.mime.as_str(), row.resp_len),
        ("application/json", length)
    );
    assert_eq!(row.hist_id, Some(1));
    let _ = std::fs::remove_file(&path);
}

/// #2044: the items of an opened project leave. Nothing of the file is
/// read for it, and no row keeps a handle into the file: a row has the
/// messages that were at hand, as copies in the store, and none that
/// were still to be read from the file.
#[test]
fn the_items_of_an_opened_project_leave_without_their_file_being_read() {
    let name = format!(
        "wp-logger-left-{}-{:016x}.wpdb",
        std::process::id(),
        rand::random::<u64>()
    );
    let path = std::env::temp_dir().join(name);
    let saved = Shared::in_memory();
    // More than are read in when a project is opened, and than the
    // Logger lists.
    let n = 6_000;
    // Each item has messages of its own: a project keeps one copy of
    // messages that are the same.
    saved.history.extend((1..=n).map(|id| {
        let mut e = item(id, "/p");
        e.req_raw = format!("GET /p HTTP/1.1\r\nX-Item: {id}\r\n\r\n").into();
        e.resp_raw = Some(format!("HTTP/1.1 200 OK\r\n\r\nitem {id}").into());
        e
    }));
    let response = saved.history.get(n).unwrap().resp_raw.unwrap().to_vec();
    crate::project::save(&path, &crate::project::capture_engine(&saved)).unwrap();
    let data = crate::project::open(&path).unwrap();
    let shared = Shared::in_memory();
    let ready = crate::project::prepare_history(&data);
    shared.history.replace_with(ready);
    while sync_logger_for_a_frame(&shared) {}
    // The newest item was looked at: its messages are at hand.
    let shown = shared.history.entry(n).unwrap();
    shown.req_raw.read_ahead();
    shown.resp_raw.as_ref().unwrap().read_ahead();
    drop(shown);
    #[cfg(debug_assertions)]
    let reads = crate::project::db::reads_here();
    shared.history.clear();
    #[cfg(debug_assertions)]
    assert_eq!(crate::project::db::reads_here(), reads);
    let rows = logger_rows(&shared);
    assert_eq!(rows.len(), webprobe_support::logger::DEFAULT_CAP);
    assert!(
        rows.iter()
            .all(|row| row.path == "/p" && row.hist_id.is_none())
    );
    let (first, last) = (&rows[0], &rows[rows.len() - 1]);
    assert!(first.request.is_none() && first.response.is_none());
    assert_eq!(last.response.as_ref().unwrap()[..], response[..]);
    let messages = (rows.iter()).flat_map(|row| [row.request.as_ref(), row.response.as_ref()]);
    assert!(
        messages
            .flatten()
            .all(|message| message.filed_as().is_none()),
        "no row holds the project file open"
    );
    let _ = std::fs::remove_file(&path);
}
