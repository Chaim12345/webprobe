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

    // What the history rows themselves hold: the struct and its strings.
    let rows = shared.history.every_row();
    let after_snapshot = live();
    let row = rows.last().expect("rows were recorded");
    let strings = [
        ("method", row.method.capacity()),
        ("host", row.host.capacity()),
        ("path", row.path.capacity()),
        ("status", row.status.capacity()),
        ("extension", row.extension.capacity()),
        ("title", row.title.capacity()),
        ("cookies", row.cookies.capacity()),
        ("ip", row.ip.capacity()),
        (
            "item_uuid",
            row.item_uuid.as_ref().map_or(0, String::capacity),
        ),
    ];
    let string_bytes: usize = strings.iter().map(|s| s.1).sum();
    let entry = std::mem::size_of::<webprobe_support::hist::HistEntry>();
    println!("heap per proxied exchange, bodies in the store: {per_row} bytes");
    println!("  HistEntry struct: {entry} bytes");
    println!("  its strings (capacity): {string_bytes} bytes {strings:?}");
    println!(
        "  everything else (the table's spare capacity, diff tracker, crawl and task state): {} bytes",
        per_row.saturating_sub(entry + string_bytes)
    );
    println!(
        "  what a view of the history holds: {} bytes per row",
        (after_snapshot.saturating_sub(before + per_row * ROWS)) / ROWS
    );
    // A regression guard, not a target. It was 1755 bytes when the issue
    // was filed, 816 after the diff tracker stopped keeping strings and
    // the table stopped doubling, and 786 after body handles and the
    // tracker's fingerprints got smaller. The engine alone is measured
    // here: the
    // app's passive audit and live crawl add their own state on top.
    assert!(
        per_row < LIMIT,
        "{per_row} bytes of heap per exchange, over the {LIMIT} guard"
    );
}

const LIMIT: usize = 900;
