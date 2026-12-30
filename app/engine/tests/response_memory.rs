//! How often a response is in memory while the proxy passes it on. One test on
//! purpose: the counting allocator is process-wide.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};

use webprobe_engine_base::net::{Shared, handle_conn};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grown(by: usize) {
    let now = LIVE.fetch_add(by, Ordering::Relaxed) + by;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

// SAFETY: every call goes straight to the system allocator with the same
// arguments; only byte counts are kept beside it.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grown(layout.size());
        // SAFETY: the caller's contract, passed on unchanged.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller's contract, passed on unchanged.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // Grown in place where the system can, so not counted as two.
        if size > layout.size() {
            grown(size - layout.size());
        } else {
            LIVE.fetch_sub(layout.size() - size, Ordering::Relaxed);
        }
        // SAFETY: the caller's contract, passed on unchanged.
        unsafe { System.realloc(ptr, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The server's and the client's side hold a small piece of the body only.
const PIECE: usize = 64 * 1024;
const SIZE: usize = 24 * 1024 * 1024;

fn serve(listener: TcpListener) {
    let (mut stream, _) = listener.accept().unwrap();
    let mut byte = [0u8; 1];
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
        head.push(byte[0]);
    }
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {SIZE}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let piece = [b'x'; PIECE];
    for _ in 0..SIZE / PIECE {
        stream.write_all(&piece).unwrap();
    }
}

#[test]
fn a_response_that_nothing_changes_is_not_copied_for_the_changes() {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = origin.local_addr().unwrap().port();
    let server = std::thread::spawn(move || serve(origin));
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(proxy.local_addr().unwrap()).unwrap();
    let (accepted, _) = proxy.accept().unwrap();
    let shared = Shared::in_memory();
    let before = LIVE.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let worker = {
        let shared = shared.clone();
        std::thread::spawn(move || handle_conn(shared, accepted))
    };
    write!(
        client,
        "GET http://127.0.0.1:{port}/big HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let (mut piece, mut received) = ([0u8; PIECE], 0);
    loop {
        match client.read(&mut piece) {
            Ok(0) | Err(_) => break,
            Ok(n) => received += n,
        }
    }
    worker.join().unwrap();
    server.join().unwrap();
    assert!(received > SIZE, "{received}");
    let row = shared.history.last().expect("the exchange has a row");
    assert!(row.resp_len > SIZE);
    let peak = PEAK.load(Ordering::Relaxed).saturating_sub(before);
    let times = peak as f64 / SIZE as f64;
    eprintln!("peak: {times:.2} times the response");
    // As it was received, and in the form that history shows.
    assert!(times < 2.2, "{times:.2} times the response in memory");
}
