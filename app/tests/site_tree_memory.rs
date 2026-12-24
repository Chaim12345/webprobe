//! DL-10: what the tree of Target > Site map keeps in heap for a million
//! distinct URLs. The counting allocator is process-wide, so nothing else that
//! allocates much may run in this test binary. (The tree's own small test comes
//! along with its file.)

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

#[expect(dead_code, reason = "the test needs less of the tree than the app")]
#[path = "../src/site_nodes.rs"]
mod site_nodes;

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
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The budget: 150 MB for a million URLs, and 250 MB when each has four
/// folders of its own. Measured in 2026-12: 80 to 136 MB, and 230 MB. (As a
/// map in every node it was 115 to 931 MB, and 2,545 MB.)
#[test]
fn a_million_urls_stay_in_the_budget() {
    // A tenth of it, since the size for each URL is the same: a debug build
    // takes a while.
    const URLS: usize = 100_000;
    type Url = fn(usize) -> String;
    let shapes: [(&str, Url, usize); 4] = [
        ("one folder", |n| format!("/p/{n}"), 150),
        (
            "a folder for each id",
            |n| format!("/api/users/{n}/profile"),
            150,
        ),
        (
            "a shop",
            |n| format!("/shop/{}/{}/item-{n}.html", n % 50, n % 5000),
            150,
        ),
        ("four folders each", |n| format!("/a/{n}/b/c/d"), 250),
    ];
    for (what, url, budget) in shapes {
        let before = LIVE.load(Ordering::Relaxed);
        let mut host = site_nodes::MapNode::default();
        for n in 0..URLS {
            // Not in their order, as traffic comes.
            host.insert(&url(n * 73_687 % 100_003), true);
        }
        let each = (LIVE.load(Ordering::Relaxed) - before) / URLS;
        assert!(!host.children.is_empty());
        assert!(each <= budget, "{what}: {each} bytes for each URL");
        eprintln!("{what}: {each} bytes for each URL");
    }
}
