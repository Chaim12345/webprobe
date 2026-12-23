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
    let shared = webprobe_engine::net::Shared::in_memory();
    // Warm up: first-use tables, the body store's first segment, the pools.
    for i in 0..200 {
        let (req, resp) = exchange(i);
        webprobe_engine::net::record(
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
        webprobe_engine::net::record(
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
    let per_row = (live() - before) / ROWS;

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
        let row = (live() - before) / ROWS;
        println!("  a history row, {what}: {row} bytes");
        assert!(
            row < ROW_LIMIT,
            "{row} bytes a row, over the {ROW_LIMIT} guard"
        );
    }
}

const LIMIT: usize = 420;
/// 104 for the row and its handle, and the path with room to grow: a million
/// rows are under 250 MB with the views that list them.
const ROW_LIMIT: usize = 160;
