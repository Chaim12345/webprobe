// Tests of `search::tests` that open a project file.

use super::*;
use crate::net::{HistEntry, Shared};
use crate::project::db::formats::{Begin, in_both_formats};
use std::sync::atomic::{AtomicUsize, Ordering};
use webprobe_support::sync::Mutex;

in_both_formats! {
    an_opened_project_is_searched_like_the_session_that_saved_it
    reading_the_project_file_shows_progress_and_can_be_stopped
}

fn entry(id: u64, host: &str, path: &str, req_body: &str, resp_body: &str) -> HistEntry {
    HistEntry {
        id,
        method: "POST".into(),
        host: host.into(),
        port: 443,
        https: true,
        path: path.into(),
        status: "200".into(),
        req_raw: format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nX-Req-Marker: reqhead{id}\r\n\r\n{req_body}"
        )
        .into_bytes()
        .into(),
        resp_raw: Some(
            format!("HTTP/1.1 200 OK\r\nX-Resp-Marker: resphead{id}\r\n\r\n{resp_body}")
                .into_bytes()
                .into(),
        ),
        ..Default::default()
    }
}

/// The messages of an opened project are read from its file, the first
/// rows' one by one and the rest together; the hits are the same.
fn an_opened_project_is_searched_like_the_session_that_saved_it(begin: Begin) {
    let shared = Shared::in_memory();
    shared
        .history
        .extend((1..=2 * READ_ONE_BY_ONE as u64).map(|id| {
            let word = if id.is_multiple_of(1000) {
                "needle"
            } else {
                "hay"
            };
            let mut e = entry(id, "a.example", "/n", "x=1", &format!("{word} {id}"));
            e.resp_len = e.resp_raw.as_ref().map_or(0, |r| r.len());
            e
        }));
    let name = format!(
        "wp-search-{}-{:016x}.wpdb",
        std::process::id(),
        rand::random::<u64>()
    );
    let path = std::env::temp_dir().join(name);
    begin(&path);
    crate::project::save(&path, &crate::project::capture_engine(&shared)).unwrap();
    let opened = Shared::in_memory();
    let data = crate::project::open(&path).unwrap();
    opened
        .history
        .replace_with(crate::project::prepare_history(&data));
    let last = opened.history.last().unwrap();
    assert!(last.req_raw.filed_as().is_some(), "still in the file");
    // Recorded since, so not in the file.
    let new = entry(90_000, "a.example", "/n", "x=1", "a needle too");
    shared.history.push(new.clone());
    opened.history.push(new);

    // The third is at the start of a body, which is not that of a message.
    let regex = SearchOptions {
        regex: true,
        ..SearchOptions::text("^needle")
    };
    // Of the history alone: a session has a Repeater tab, without the term.
    let without = SearchOptions {
        negative_match: true,
        tools: SearchTools::only(SearchSource::Proxy),
        ..SearchOptions::text("hay")
    };
    for (opts, hits) in [
        (SearchOptions::text("needle"), 5),
        (without, 5),
        (regex, 4),
        (SearchOptions::text("nowhere"), 0),
    ] {
        let found = search_all(&opened, &opts).unwrap();
        assert_eq!(found, search_all(&shared, &opts).unwrap());
        assert_eq!(found.0.len(), hits, "{}", opts.text);
    }
    let _ = std::fs::remove_file(&path);
}

/// A search that reads the file says how far it is, and a stop is seen
/// within what one worker reads at a time.
fn reading_the_project_file_shows_progress_and_can_be_stopped(begin: Begin) {
    let shared = Shared::in_memory();
    let rows = 1..=4000u64;
    shared
        .history
        .extend(rows.map(|id| entry(id, "a.example", "/n", "x=1", "hay")));
    let name = format!(
        "wp-search-stop-{}-{:016x}.wpdb",
        std::process::id(),
        rand::random::<u64>()
    );
    let path = std::env::temp_dir().join(name);
    begin(&path);
    crate::project::save(&path, &crate::project::capture_engine(&shared)).unwrap();
    let data = crate::project::open(&path).unwrap();
    let ready = crate::project::prepare_history(&data);
    let row = ready.shot().at(0).unwrap();
    let request = row.request();
    let (_, bodies) = request.filed_as().expect("in the file");
    let all = bodies.matching(&|_| true, &|| false, &|_| ()).unwrap();
    // Every request is another one, and so is every response.
    assert_eq!(all.len(), 8000);
    let shares = Mutex::new(Vec::new());
    let looked = AtomicUsize::new(0);
    let some = |message: &[u8]| {
        looked.fetch_add(1, Ordering::SeqCst);
        message.starts_with(b"POST")
    };
    let found = bodies.matching(&some, &|| false, &|share| shares.lock().push(share));
    assert_eq!(found.unwrap().len(), 4000);
    assert_eq!(looked.load(Ordering::SeqCst), 8000, "each is read once");
    // Told by several workers, so not in order; one of them ends it.
    assert!(shares.lock().contains(&1.0));
    assert!(
        shares
            .lock()
            .iter()
            .all(|share| (0.0..=1.0).contains(share))
    );

    looked.store(0, Ordering::SeqCst);
    let stop = || looked.load(Ordering::SeqCst) >= 100;
    assert!(bodies.matching(&some, &stop, &|_| ()).is_none());
    // What the workers had in hand when it was asked for.
    assert!(looked.load(Ordering::SeqCst) < 200);
    let _ = std::fs::remove_file(&path);
}
