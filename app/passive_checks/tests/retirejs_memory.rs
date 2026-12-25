//! #2034: what the compiled Retire.js patterns hold, from the first passive
//! audit on and for as long as the process runs. One test, alone in its
//! binary: the counting allocator is process-wide.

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

#[test]
fn the_compiled_repository_holds_a_few_megabytes() {
    let before = LIVE.load(Ordering::Relaxed);
    let repository = webprobe_passive_checks::retirejs::repository().expect("the repository");
    let held = LIVE.load(Ordering::Relaxed) - before;
    // Held from here on: the repository is kept for the process.
    assert!(held > 1 << 20 && std::sync::Arc::strong_count(&repository) > 1);
    println!("the Retire.js repository, compiled: {} KB", held / 1024);
    // A guard, not a target: 10.6 MB when the patterns became byte
    // patterns, 48 MB before, when each step of a long gap was a state for
    // every UTF-8 sequence.
    assert!(held < LIMIT, "{held} bytes, over the {LIMIT} guard");
}

const LIMIT: usize = 14 << 20;
