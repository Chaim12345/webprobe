//! #1852: content discovery drops a not-found page as soon as it is
//! compared, so a run's heap does not grow with the number of requests.
//! One test on purpose: the counting allocator is process-wide.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use webprobe_engine_base::discovery::{DiscoveryConfig, Sender, start};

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

#[test]
fn not_found_pages_are_not_kept_until_the_wave_ends() {
    const PAGE: usize = 100 * 1024;
    const REQUESTS: usize = 400;
    const THREADS: usize = 4;
    let before = LIVE.load(Ordering::Relaxed);
    let peak = Arc::new(AtomicUsize::new(0));
    let p = peak.clone();
    let send: Sender = Arc::new(move |_req: &[u8]| {
        let mut page = b"HTTP/1.1 404 Not Found\r\n\r\n".to_vec();
        page.resize(PAGE, b'x');
        p.fetch_max(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
        Ok(page)
    });
    let cfg = DiscoveryConfig {
        file_words: (0..REQUESTS).map(|i| format!("w{i}")).collect(),
        extensions: Vec::new(),
        threads: THREADS,
        ..Default::default()
    };
    let run = start(cfg, "example.test".into(), send, Arc::new(|_| true));
    while !run.done.load(Ordering::SeqCst) {
        std::thread::park_timeout(std::time::Duration::from_millis(5));
    }
    assert!(run.sent.load(Ordering::SeqCst) >= REQUESTS);
    assert!(run.found.lock().is_empty());
    let pages = peak.load(Ordering::Relaxed).saturating_sub(before) / PAGE;
    // One page per thread, and room for the run's own lists.
    assert!(
        pages <= 4 * THREADS,
        "{pages} pages of {REQUESTS} in memory at once"
    );
}
