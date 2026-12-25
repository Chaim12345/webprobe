//! DL-6: what the save code keeps in heap for each history item of a
//! database project, after a save and after an open. It stays for as long as
//! the process runs, so for a long history it counts like the rows do. One
//! test on purpose: the counting allocator is process-wide, so nothing else
//! may allocate in this test binary while a figure is read. (SQLite's own
//! cache is not counted: it allocates in C and has a fixed size.)

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use webprobe_engine_base::project::{self, ProjectData, ProjectHistory};
use webprobe_support::hist::HistEntry;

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

fn item(id: u64) -> ProjectHistory {
    let entry = HistEntry {
        id,
        method: "GET".into(),
        host: "h.test".into(),
        port: 80,
        path: format!("/p/{id}"),
        status: "200".into(),
        req_raw: format!("GET /p/{id} HTTP/1.1\r\nHost: h.test\r\n\r\n").into(),
        resp_raw: Some(format!("HTTP/1.1 200 OK\r\n\r\n{id}").into()),
        ..Default::default()
    };
    ProjectHistory::from_entry(&entry)
}

#[test]
fn a_saved_or_opened_project_keeps_a_few_bytes_an_item() {
    const ROWS: usize = 20_000;
    const LIMIT: usize = 24;
    let dir = std::env::temp_dir().join(format!("wp-project-memory-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // Warm up: first-use tables and the save's threads.
    let few = dir.join("few.wpdb");
    let data = ProjectData {
        history: (1..=100).map(item).collect(),
        ..Default::default()
    };
    project::save(&few, &data).unwrap();
    drop(project::load(&few).unwrap());
    drop(data);

    let path = dir.join("many.wpdb");
    let before = live();
    let data = ProjectData {
        history: (1..=ROWS as u64).map(item).collect(),
        ..Default::default()
    };
    project::save(&path, &data).unwrap();
    drop(data);
    let saved = live().saturating_sub(before) / ROWS;
    // What is known of the file is replaced by what the open finds.
    drop(project::load(&path).unwrap());
    let opened = live().saturating_sub(before) / ROWS;
    let _ = std::fs::remove_dir_all(&dir);
    println!("kept for each item: {saved} bytes after a save, {opened} after an open");
    // It was 152 bytes while the hashes of a row's bodies were kept.
    assert!(
        saved < LIMIT && opened < LIMIT,
        "{saved} and {opened} bytes an item, over the {LIMIT} guard"
    );
}
