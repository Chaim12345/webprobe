//! #1696: what one proxied exchange costs in heap besides its bodies, and
//! where that goes. One test on purpose: the counting allocator is
//! process-wide, so nothing else may allocate in this test binary while a
//! figure is read.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call goes straight to the system allocator with the same
// arguments; only a byte count is kept beside it.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller's contract, passed on unchanged.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller's contract, passed on unchanged.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LIVE.fetch_add(new_size, Ordering::Relaxed);
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller's contract, passed on unchanged.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn live() -> usize {
    LIVE.load(Ordering::Relaxed)
}

/// How much more is held than at `before`. The body store's threads may
/// free something of theirs between the two readings, so what grew by
/// nothing can read as a little less than nothing: that is none.
fn grown(before: usize) -> usize {
    live().saturating_sub(before)
}

/// The exchange of the issue's measurement: about 1.3 KB in all, a GET with
/// cookies and a 1 KB HTML response. Both messages are over the size at
/// which a body goes to the on-disk store, so neither is counted here.
fn exchange(i: usize) -> (Vec<u8>, Vec<u8>) {
    let req = format!(
        "GET /catalog/item/{i}?ref=list&page={} HTTP/1.1\r\nHost: host{}.shop.example\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml\r\nAccept-Language: en-GB,en;q=0.9\r\nCookie: sid=0123456789abcdef; theme=light\r\nConnection: keep-alive\r\n\r\n",
        i % 50,
        i % 25
    );
    let body = format!(
        "<html><head><title>Item {i}</title></head><body>{}</body></html>",
        "<p>hello world, plain text</p>".repeat(30)
    );
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nServer: nginx\r\nSet-Cookie: seen={i}; Path=/\r\n\r\n{body}",
        body.len()
    );
    (req.into_bytes(), resp.into_bytes())
}

#[test]
fn heap_per_proxied_exchange_besides_the_bodies() {
    const ROWS: usize = 20_000;
    let shared = webprobe_engine_base::net::Shared::in_memory();
    // Warm up: first-use tables, the body store's first segment, the pools.
    for i in 0..200 {
        let (req, resp) = exchange(i);
        webprobe_engine_base::net::record(
            &shared,
            &req,
            Some(resp),
            None,
            80,
            false,
            8080,
            false,
            &Default::default(),
            Default::default(),
        );
    }
    let before = live();
    for i in 200..200 + ROWS {
        let (req, resp) = exchange(i);
        webprobe_engine_base::net::record(
            &shared,
            &req,
            Some(resp),
            None,
            80,
            false,
            8080,
            false,
            &Default::default(),
            Default::default(),
        );
    }
    let per_row = grown(before) / ROWS;

    println!("heap per proxied exchange, messages in the store: {per_row} bytes");
    // A regression guard, not a target. It was 1755 bytes when the issue
    // was filed, and 786 before the history became an index (DL-6). The rest
    // beside the rows is the diff tracker, which ends at a number of
    // locations, and the crawl's and the tasks' state. The engine alone is
    // measured here: the app's passive audit and live crawl add their own.
    assert!(
        per_row < LIMIT,
        "{per_row} bytes of heap per exchange, over the {LIMIT} guard"
    );
    drop(shared);

    // What the history itself holds of an item: the index row, one handle to
    // the rest, and the path. As much for messages of a few bytes, which were
    // kept in memory before.
    for (what, small) in [("1.3 KB of messages", false), ("small messages", true)] {
        let history = webprobe_session::history::ProxyHistory::default();
        let before = live();
        for i in 0..ROWS {
            let (mut req, mut resp) = exchange(i);
            if small {
                req = format!("GET /catalog/item/{i} HTTP/1.1\r\n\r\n").into_bytes();
                resp = b"HTTP/1.1 204 No Content\r\n\r\n".to_vec();
            }
            history.push(webprobe_support::hist::HistEntry {
                id: i as u64 + 1,
                method: "GET".into(),
                host: format!("host{}.shop.example", i % 25),
                port: 80,
                path: format!("/catalog/item/{i}?ref=list&page={}", i % 50),
                status: "200".into(),
                resp_len: resp.len(),
                title: format!("Item {i}"),
                cookies: format!("seen={i}"),
                req_raw: req.into(),
                resp_raw: Some(resp.into()),
                ..Default::default()
            });
        }
        let row = grown(before) / ROWS;
        println!("  a history row, {what}: {row} bytes");
        assert!(
            row < ROW_LIMIT,
            "{row} bytes a row, over the {ROW_LIMIT} guard"
        );
    }
    logger_rows();
}

/// What a row of the Logger costs (#1696). Run from the one test of this
/// file: see the top.
fn logger_rows() {
    use webprobe_engine_base::net::{log_store, logger_rows, sync_logger};
    use webprobe_support::logger::LogEntry;
    // Under the Logger's cap of 5,000 rows, so that every row stays.
    const ROWS: usize = 4_000;
    let shared = webprobe_engine_base::net::Shared::in_memory();
    let record = |i: usize| {
        let (req, resp) = exchange(i);
        webprobe_engine_base::net::record(
            &shared,
            &req,
            Some(resp),
            None,
            80,
            false,
            8080,
            false,
            &Default::default(),
            Default::default(),
        );
    };
    // The room for the rows is taken at once, so that a figure does not
    // depend on where the list last grew.
    for _ in 0..5_000 {
        log_store(&shared).lock().logger.push(LogEntry::default());
    }
    log_store(&shared).lock().logger.clear();
    sync_logger(&shared);

    // A proxied exchange: the row refers to its history item.
    (0..ROWS).for_each(record);
    let before = live();
    sync_logger(&shared);
    let proxied = grown(before) / ROWS;
    assert_eq!(log_store(&shared).lock().logger.len(), ROWS);
    println!("a Logger row of a proxied exchange: {proxied} bytes besides the list's 48");
    assert!(
        proxied < PROXIED_LOGGER_ROW_LIMIT,
        "{proxied} bytes, over the {PROXIED_LOGGER_ROW_LIMIT} guard"
    );
    let shown = logger_rows(&shared);
    assert_eq!(shown.len(), ROWS);
    assert_eq!(shown[7].path, "/catalog/item/7?ref=list&page=7");
    assert_eq!(shown[7].host, "host7.shop.example");
    drop(shown);

    // The history is cleared: each row gets its copy of what it showed.
    let before = live();
    log_store(&shared).lock().logger.clear();
    let freed = before.saturating_sub(live());
    assert!(freed < ROWS * PROXIED_LOGGER_ROW_LIMIT, "{freed}");
    (ROWS..2 * ROWS).for_each(record);
    sync_logger(&shared);
    let before = live();
    // What the history itself gives back is not the Logger's: taken first.
    let history = shared.history.shot();
    shared.history.clear();
    let kept = grown(before) / ROWS;
    drop(history);
    println!("the same row once its item left the history: {kept} bytes more");
    assert!(
        kept < OWN_LOGGER_ROW_LIMIT,
        "{kept} bytes, over the {OWN_LOGGER_ROW_LIMIT} guard"
    );
    assert_eq!(
        logger_rows(&shared)[7].path,
        format!(
            "/catalog/item/{}?ref=list&page={}",
            ROWS + 7,
            (ROWS + 7) % 50
        )
    );

    // A tool's send, which only the Logger has. Its messages are counted
    // apart: they are what the Logger's memory limit is for.
    log_store(&shared).lock().logger.clear();
    let before = live();
    for i in 0..ROWS {
        let row = LogEntry {
            ts: 1_800_000_000 + i as u64,
            tool: "Repeater".into(),
            method: "GET".into(),
            host: format!("host{}.shop.example", i % 25),
            port: 443,
            https: true,
            path: format!("/catalog/item/{i}?ref=list&page={}", i % 50),
            status: "200".into(),
            req_len: 310,
            resp_len: 1_150,
            mime: "text/html".into(),
            source: "repeater".into(),
            timing: Some(Default::default()),
            param_count: Some(2),
            ..Default::default()
        };
        log_store(&shared).lock().logger.push(row);
    }
    let sent = grown(before) / ROWS;
    println!("a Logger row of a tool's send, without its messages: {sent} bytes more");
    assert!(
        sent < OWN_LOGGER_ROW_LIMIT,
        "{sent} bytes, over the {OWN_LOGGER_ROW_LIMIT} guard"
    );
}

const LIMIT: usize = 420;
/// 104 for the row and its handle, and the path with room to grow: a million
/// rows are under 250 MB with the views that list them.
const ROW_LIMIT: usize = 160;
/// A Logger row is 48 bytes in a list that has its room from the start. A
/// row of a proxied exchange has nothing else: it reads its history item.
/// It was 438 bytes when each row was a copy (a struct of 360 and its texts).
const PROXIED_LOGGER_ROW_LIMIT: usize = 8 + IDENTITY;
/// A row with an exchange of its own: 168 bytes and the path more, and
/// nothing for a message that is in the on-disk store (#2044). A tool's
/// row was 483 bytes.
const OWN_LOGGER_ROW_LIMIT: usize = 220 + IDENTITY;
/// With the feature f26 each row has an identity of its own: 84 bytes.
const IDENTITY: usize = if cfg!(feature = "f26") { 84 } else { 0 };
