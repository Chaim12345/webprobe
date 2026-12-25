//! Pages are drawn off the UI thread, by one worker that keeps one browser.
//!
//! A pane asks with [`Pages::ask`] and looks in on each frame with
//! [`Pages::take`]; neither waits for the browser. Only the newest page a
//! pane asked for is kept waiting, so going through a list quickly does not
//! queue up a page per row. The worker ends, and its browser with it, once
//! nothing has been asked for in [`IDLE`].

use std::collections::{HashMap, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, PoisonError};
use std::time::Duration;

use sha2::{Digest, Sha256};
use webprobe_support::sync::Mutex;
use webprobe_support::util;

use super::recorded::{Asked, Index, Lookup, Recorded};
use super::{Page, Picture, RenderError, Renderer};
use crate::net::Shared;

/// How long a browser is kept for the next page.
const IDLE: Duration = Duration::from_secs(60);
/// What the cache holds at most: compressed pictures, not pixels.
const CACHE_BYTES: usize = 32 * 1024 * 1024;
const CACHE_PICTURES: usize = 64;
/// The worker's thread name.
const WORKER: &str = "page-render";

/// Turns a picture file into width, height and RGBA pixels. The viewer has
/// the decoder; it runs on the worker.
pub type Decode = fn(&[u8]) -> Option<(usize, usize, Vec<u8>)>;
/// Called when a page is done, to have it shown.
pub type Wake = Arc<dyn Fn() + Send + Sync>;
/// Makes what draws the pages; it is dropped when the worker goes idle.
type Make = Arc<dyn Fn(Arc<AtomicBool>) -> Box<dyn Draw> + Send + Sync>;

/// What draws a page: the browser, or a stand-in under test.
trait Draw {
    fn draw(&mut self, page: &Page, recorded: &mut dyn Recorded) -> Result<Picture, RenderError>;
}

impl Draw for Renderer {
    fn draw(&mut self, page: &Page, recorded: &mut dyn Recorded) -> Result<Picture, RenderError> {
        Renderer::draw(self, page, recorded)
    }
}

/// A drawn page, ready to show.
#[derive(Clone, Debug)]
pub struct Drawn {
    pub picture: Arc<Picture>,
    /// Width, height and RGBA pixels, when the viewer gave a decoder.
    pub pixels: Option<(usize, usize, Vec<u8>)>,
}

/// Where a page a pane asked for has got to.
#[derive(Debug)]
pub enum Progress {
    Waiting,
    /// Handed over once: the pane keeps it.
    Done(Result<Drawn, RenderError>),
    /// Not known any more (replaced, or left lying too long): ask again.
    Gone,
}

struct Job {
    pane: String,
    ticket: u64,
    page: Page,
}

type Key = [u8; 32];

/// Everything a picture depends on but the recorded files it was drawn
/// with, which are kept with it ([`Held::asked`]).
fn key(page: &Page) -> Key {
    let mut hash = Sha256::new();
    hash.update([
        u8::from(page.scripts),
        u8::from(page.url.is_some()),
        u8::from(page.history.is_some()),
        u8::from(page.at.is_some()),
    ]);
    hash.update(page.at.unwrap_or(0).to_le_bytes());
    hash.update(page.width.to_le_bytes());
    hash.update(page.max_side.to_le_bytes());
    let url = page.url.as_deref().unwrap_or("");
    hash.update((url.len() as u64).to_le_bytes());
    hash.update(url);
    hash.update(&page.response);
    hash.finalize().into()
}

/// A picture and what its page asked the history for. The picture is good
/// for as long as the history would answer the same.
#[derive(Clone)]
struct Held {
    picture: Arc<Picture>,
    asked: Arc<Asked>,
}

/// The pictures drawn last, the oldest first.
#[derive(Default)]
struct Cache {
    held: VecDeque<(Key, Held)>,
    bytes: usize,
}

impl Cache {
    fn get(&mut self, key: &Key) -> Option<Held> {
        let at = self.held.iter().position(|(k, _)| k == key)?;
        let entry = self.held.remove(at)?;
        let held = entry.1.clone();
        self.held.push_back(entry);
        Some(held)
    }

    fn put(&mut self, key: Key, new: Held) {
        if let Some(at) = self.held.iter().position(|(k, _)| *k == key)
            && let Some((_, old)) = self.held.remove(at)
        {
            self.bytes -= old.picture.png.len();
        }
        self.bytes += new.picture.png.len();
        self.held.push_back((key, new));
        while self.bytes > CACHE_BYTES || self.held.len() > CACHE_PICTURES {
            let Some((_, oldest)) = self.held.pop_front() else {
                break;
            };
            self.bytes -= oldest.picture.png.len();
        }
    }
}

struct State {
    jobs: VecDeque<Job>,
    /// The ticket being drawn.
    current: Option<u64>,
    /// Finished pages not yet taken, by pane.
    done: HashMap<String, (u64, Result<Drawn, RenderError>)>,
    last_ticket: u64,
    running: bool,
    cache: Cache,
    decode: Option<Decode>,
    wake: Option<Wake>,
    make: Make,
    idle: Duration,
    /// A page's scripts were refused after trying the browser's sandbox.
    /// That trial has one answer for as long as the program runs.
    no_sandbox: bool,
}

struct Inner {
    state: Mutex<State>,
    asked: Condvar,
    /// A page is done, for [`Pages::draw`].
    finished: Condvar,
    stop: Arc<AtomicBool>,
}

/// The pages of one session being drawn. Cloning shares them.
#[derive(Clone)]
pub struct Pages(Arc<Inner>);

impl Default for Pages {
    fn default() -> Self {
        Self::with(Arc::new(|stop| Box::new(Renderer::new(stop))), IDLE)
    }
}

impl Pages {
    /// The session's own.
    pub fn of(shared: &Shared) -> Pages {
        shared.tool_state.get_or_insert()
    }

    fn with(make: Make, idle: Duration) -> Self {
        Self(Arc::new(Inner {
            state: Mutex::new(State {
                jobs: VecDeque::new(),
                current: None,
                done: HashMap::new(),
                last_ticket: 0,
                running: false,
                cache: Cache::default(),
                decode: None,
                wake: None,
                make,
                idle,
                no_sandbox: false,
            }),
            asked: Condvar::new(),
            finished: Condvar::new(),
            stop: Arc::new(AtomicBool::new(false)),
        }))
    }

    /// With the tests' time limits.
    #[cfg(test)]
    pub(super) fn patient() -> Self {
        struct Patient(Renderer);
        impl Draw for Patient {
            fn draw(
                &mut self,
                page: &Page,
                recorded: &mut dyn Recorded,
            ) -> Result<Picture, RenderError> {
                self.0.draw_with(page, recorded, super::tests::patient())
            }
        }
        Self::with(
            Arc::new(|stop| Box::new(Patient(Renderer::new(stop)))),
            IDLE,
        )
    }

    /// Give the viewer's decoder and its wake-up call.
    pub fn set_viewer(&self, decode: Decode, wake: Wake) {
        let mut state = self.0.state.lock();
        state.decode = Some(decode);
        state.wake = Some(wake);
    }

    pub fn has_viewer(&self) -> bool {
        self.0.state.lock().decode.is_some()
    }

    /// Whether a page's scripts are known to be refused here, so that the
    /// switch for them can say so before it is used.
    pub fn scripts_refused(&self) -> bool {
        super::scripts_refused() || self.0.state.lock().no_sandbox
    }

    /// Have `page` drawn for `pane`, in place of any page it still waits
    /// for. Returns the ticket to look for with [`Self::take`].
    pub fn ask(&self, pane: &str, page: Page) -> u64 {
        let mut state = self.0.state.lock();
        state.last_ticket += 1;
        let ticket = state.last_ticket;
        state.jobs.retain(|job| job.pane != pane);
        state.done.remove(pane);
        if self.0.stop.load(Ordering::SeqCst) {
            let stopped = (ticket, Err(RenderError::Stopped));
            state.done.insert(pane.to_string(), stopped);
            return ticket;
        }
        state.jobs.push_back(Job {
            pane: pane.to_string(),
            ticket,
            page,
        });
        if state.running {
            self.0.asked.notify_one();
            return ticket;
        }
        let inner = self.0.clone();
        match util::try_spawn_named(WORKER, move || work(&inner)) {
            Ok(_) => state.running = true,
            Err(e) => {
                state.jobs.clear();
                let failed = (ticket, Err(RenderError::browser("start", e)));
                state.done.insert(pane.to_string(), failed);
            }
        }
        ticket
    }

    /// How far `ticket` is. A finished page is given out once.
    pub fn take(&self, pane: &str, ticket: u64) -> Progress {
        let mut state = self.0.state.lock();
        if state.done.get(pane).is_some_and(|(t, _)| *t == ticket)
            && let Some((_, outcome)) = state.done.remove(pane)
        {
            return Progress::Done(outcome);
        }
        if state.current == Some(ticket) || state.jobs.iter().any(|job| job.ticket == ticket) {
            Progress::Waiting
        } else {
            Progress::Gone
        }
    }

    /// Have `page` drawn and wait for it: for a tool call, never for a
    /// frame. Each step has its time limit, so this ends.
    pub fn draw(&self, page: Page) -> Result<Drawn, RenderError> {
        static CALLS: AtomicU64 = AtomicU64::new(0);
        let pane = format!("call-{}", CALLS.fetch_add(1, Ordering::Relaxed));
        let ticket = self.ask(&pane, page);
        loop {
            match self.take(&pane, ticket) {
                Progress::Done(outcome) => return outcome,
                Progress::Gone => return Err(RenderError::Stopped),
                Progress::Waiting => {}
            }
            // It may be done since the look above: hence the short wait.
            let state = self.0.state.lock();
            drop(
                self.0
                    .finished
                    .wait_timeout(state, Duration::from_millis(100))
                    .unwrap_or_else(PoisonError::into_inner),
            );
        }
    }

    /// How many pages have been asked for so far.
    pub fn asked(&self) -> u64 {
        self.0.state.lock().last_ticket
    }

    /// End the worker and its browser, for when the program exits.
    pub fn stop(&self) {
        self.0.stop.store(true, Ordering::SeqCst);
        // Taken so that a worker about to wait has begun to, and hears it.
        drop(self.0.state.lock());
        self.0.asked.notify_all();
        util::wait_for_workers(|name| name == WORKER, Duration::from_secs(4));
    }
}

/// The next job, or None when the worker is to end.
fn next_job(inner: &Inner) -> Option<Job> {
    let mut state = inner.state.lock();
    let mut idle = false;
    loop {
        if inner.stop.load(Ordering::SeqCst) || (idle && state.jobs.is_empty()) {
            state.running = false;
            // Pages nobody came back for, and at a stop those not begun. Who
            // asked after the stop has its answer here already.
            state
                .done
                .retain(|_, (_, outcome)| matches!(outcome, Err(RenderError::Stopped)));
            state.jobs.clear();
            return None;
        }
        if let Some(job) = state.jobs.pop_front() {
            state.current = Some(job.ticket);
            return Some(job);
        }
        let wait = state.idle;
        let (guard, timeout) = inner
            .asked
            .wait_timeout(state, wait)
            .unwrap_or_else(PoisonError::into_inner);
        state = guard;
        idle = timeout.timed_out();
    }
}

/// What the worker keeps between pages, and drops when it goes idle.
#[derive(Default)]
struct Desk {
    drawer: Option<Box<dyn Draw>>,
    index: Index,
}

fn work(inner: &Inner) {
    let mut desk = Desk::default();
    while let Some(job) = next_job(inner) {
        let outcome = catch_unwind(AssertUnwindSafe(|| draw(inner, &mut desk, &job.page)))
            .unwrap_or_else(|_| {
                // Its browser is ended with it.
                desk = Desk::default();
                Err(RenderError::browser("drawing", "it stopped unexpectedly"))
            });
        // Without a viewer this is a command that may exit as soon as it has
        // its picture, and a browser kept for later would outlive it.
        let last = {
            let state = inner.state.lock();
            state.wake.is_none() && state.jobs.is_empty()
        };
        if last {
            desk.drawer = None;
        }
        let wake = {
            let mut state = inner.state.lock();
            state.current = None;
            // Root and the setting are looked at each time instead.
            if matches!(outcome, Err(RenderError::ScriptsNeedSandbox)) && !super::scripts_refused()
            {
                state.no_sandbox = true;
            }
            // Not if the pane has asked for another page since.
            if !state.jobs.iter().any(|next| next.pane == job.pane) {
                state.done.insert(job.pane, (job.ticket, outcome));
            }
            state.wake.clone()
        };
        inner.finished.notify_all();
        if let Some(wake) = wake {
            wake();
        }
    }
}

/// One page, from the cache or the browser, with its pixels.
fn draw(inner: &Inner, desk: &mut Desk, page: &Page) -> Result<Drawn, RenderError> {
    let key = key(page);
    let Desk { drawer, index } = desk;
    if let Some(history) = &page.history {
        index.follow(history);
    }
    let (cached, decode, make) = {
        let mut state = inner.state.lock();
        (state.cache.get(&key), state.decode, state.make.clone())
    };
    let current = |held: &Held| {
        let mut asked = held.asked.iter();
        asked.all(|(url, found)| index.find(url, page.at) == *found)
    };
    let picture = match cached.filter(current) {
        Some(held) => held.picture,
        None => {
            let drawer = drawer.get_or_insert_with(|| make(inner.stop.clone()));
            let mut lookup = Lookup::new(index, page.history.as_ref(), page.at);
            let picture = Arc::new(drawer.draw(page, &mut lookup)?);
            if let Some(asked) = lookup.into_asked() {
                let held = Held {
                    picture: picture.clone(),
                    asked: Arc::new(asked),
                };
                inner.state.lock().cache.put(key, held);
            }
            picture
        }
    };
    let pixels = match decode {
        Some(decode) => Some(decode(&picture.png).ok_or_else(|| {
            RenderError::browser("Page.captureScreenshot", "the picture could not be read")
        })?),
        None => None,
    };
    Ok(Drawn { picture, pixels })
}

#[cfg(test)]
mod tests {
    use super::super::recorded::{History, testing::row};
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc::{Receiver, Sender, channel};

    /// What every page of these tests loads.
    const CSS: &str = "http://a.test/x.css";

    /// Draws a one-byte picture per page. With a gate, each page waits for
    /// a word from the test; `boom` in a page makes it panic.
    struct Stub {
        gate: Option<Arc<Mutex<Receiver<()>>>>,
        drawn: Arc<Mutex<Vec<String>>>,
        alive: Arc<AtomicUsize>,
    }

    impl Draw for Stub {
        fn draw(
            &mut self,
            page: &Page,
            recorded: &mut dyn Recorded,
        ) -> Result<Picture, RenderError> {
            recorded.answer(CSS);
            let name = String::from_utf8_lossy(&page.response).into_owned();
            self.drawn.lock().push(name.clone());
            if let Some(gate) = &self.gate {
                gate.lock().recv().unwrap();
            }
            assert!(name != "boom", "asked to fail");
            Ok(picture(1))
        }
    }

    impl Drop for Stub {
        fn drop(&mut self) {
            self.alive.fetch_sub(1, Ordering::SeqCst);
        }
    }

    fn picture(size: usize) -> Picture {
        Picture {
            png: vec![0; size],
            width: 1,
            height: 1,
            cut: false,
            url_known: true,
            recorded: 0,
        }
    }

    fn held(size: usize) -> Held {
        Held {
            picture: Arc::new(picture(size)),
            asked: Arc::default(),
        }
    }

    struct Bench {
        pages: Pages,
        drawn: Arc<Mutex<Vec<String>>>,
        alive: Arc<AtomicUsize>,
        done: Receiver<()>,
    }

    fn bench(gate: Option<Receiver<()>>, idle: Duration) -> Bench {
        let drawn = Arc::new(Mutex::new(Vec::new()));
        let alive = Arc::new(AtomicUsize::new(0));
        let gate = gate.map(|g| Arc::new(Mutex::new(g)));
        let (log, live) = (drawn.clone(), alive.clone());
        let pages = Pages::with(
            Arc::new(move |_| {
                live.fetch_add(1, Ordering::SeqCst);
                Box::new(Stub {
                    gate: gate.clone(),
                    drawn: log.clone(),
                    alive: live.clone(),
                })
            }),
            idle,
        );
        let (tx, done): (Sender<()>, _) = channel();
        let tx = Mutex::new(tx);
        pages.set_viewer(
            |_| Some((1, 1, vec![0; 4])),
            Arc::new(move || {
                let _ = tx.lock().send(());
            }),
        );
        Bench {
            pages,
            drawn,
            alive,
            done,
        }
    }

    impl Bench {
        fn wait(&self) {
            self.done
                .recv_timeout(Duration::from_secs(10))
                .expect("a page is done");
        }
    }

    fn page(name: &str) -> Page {
        Page {
            response: name.as_bytes().to_vec(),
            url: None,
            at: None,
            history: None,
            scripts: false,
            width: 640,
            max_side: 100,
        }
    }

    fn done(progress: Progress) -> Result<Drawn, RenderError> {
        match progress {
            Progress::Done(outcome) => outcome,
            other => panic!("not done: {other:?}"),
        }
    }

    const LONG: Duration = Duration::from_secs(60);

    #[test]
    fn only_the_newest_page_a_pane_asked_for_is_drawn_next() {
        let (go, gate) = channel();
        let b = bench(Some(gate), LONG);
        let first = b.pages.ask("a", page("1"));
        // Wait until the worker holds page 1, so the next ones queue up.
        while b.drawn.lock().is_empty() {
            std::thread::yield_now();
        }
        assert!(matches!(b.pages.take("a", first), Progress::Waiting));
        let passed = b.pages.ask("a", page("2"));
        let other = b.pages.ask("b", page("3"));
        let last = b.pages.ask("a", page("4"));
        assert!(matches!(b.pages.take("a", passed), Progress::Gone));
        for _ in 0..3 {
            go.send(()).unwrap();
            b.wait();
        }
        assert_eq!(*b.drawn.lock(), ["1", "3", "4"], "page 2 was passed by");
        assert!(done(b.pages.take("b", other)).is_ok());
        assert!(done(b.pages.take("a", last)).unwrap().pixels.is_some());
        assert!(
            matches!(b.pages.take("a", last), Progress::Gone),
            "handed over once"
        );
    }

    #[test]
    fn a_page_already_drawn_comes_from_the_cache() {
        let b = bench(None, LONG);
        for _ in 0..2 {
            let ticket = b.pages.ask("a", page("same"));
            b.wait();
            assert!(done(b.pages.take("a", ticket)).is_ok());
        }
        assert_eq!(b.drawn.lock().len(), 1);
    }

    /// A picture drawn before its style sheet was recorded is drawn again
    /// once there is one, and other traffic leaves it alone.
    #[test]
    fn a_cached_picture_is_used_until_the_history_has_other_files_for_it() {
        let shared = Shared::in_memory();
        let b = bench(None, LONG);
        let mut p = page("p");
        p.history = Some(History::of(&shared));
        let draws = || {
            let ticket = b.pages.ask("a", p.clone());
            b.wait();
            assert!(done(b.pages.take("a", ticket)).is_ok());
            b.drawn.lock().len()
        };
        assert_eq!((draws(), draws()), (1, 1));
        let other = "http://a.test/other";
        shared.history.push(row(1, 1, other, "text/css", ""));
        assert_eq!(draws(), 1);
        shared.history.push(row(2, 1, CSS, "text/css", ""));
        assert_eq!((draws(), draws()), (2, 2));
    }

    #[test]
    fn a_picture_depends_on_the_page_the_address_the_scripts_and_the_width() {
        let base = page("x");
        let mut others = vec![page("y")];
        for change in [
            (|p: &mut Page| p.scripts = true) as fn(&mut Page),
            |p| p.width = 800,
            |p| p.url = Some(String::new()),
            |p| p.url = Some("http://a.test/".into()),
            |p| p.at = Some(0),
        ] {
            let mut p = base.clone();
            change(&mut p);
            others.push(p);
        }
        let mut keys: Vec<Key> = others.iter().map(key).collect();
        keys.push(key(&base));
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), 7);
        assert_eq!(key(&base), key(&base.clone()));
    }

    #[test]
    fn the_cache_is_bounded_in_bytes_and_in_pictures() {
        let mut cache = Cache::default();
        let name = |i: usize| -> Key { Sha256::digest(i.to_le_bytes()).into() };
        for i in 0..CACHE_PICTURES + 5 {
            cache.put(name(i), held(1));
            assert!(cache.get(&name(0)).is_some(), "the one in use stays");
        }
        assert_eq!(cache.held.len(), CACHE_PICTURES);
        assert!(cache.get(&name(1)).is_none(), "the least used one went");
        cache.put(name(1000), held(CACHE_BYTES));
        assert_eq!(cache.held.len(), 1, "a large picture takes the room");
        cache.put(name(1001), held(CACHE_BYTES + 1));
        assert_eq!((cache.held.len(), cache.bytes), (0, 0));
    }

    #[test]
    fn an_idle_worker_ends_its_browser_and_a_new_page_starts_another() {
        let b = bench(None, Duration::from_millis(20));
        b.pages.ask("a", page("1"));
        b.wait();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while b.alive.load(Ordering::SeqCst) != 0 {
            assert!(std::time::Instant::now() < deadline, "the browser stayed");
            std::thread::yield_now();
        }
        b.pages.ask("a", page("2"));
        b.wait();
        assert_eq!(*b.drawn.lock(), ["1", "2"]);
    }

    #[test]
    fn a_caller_can_wait_for_its_page() {
        let b = bench(None, LONG);
        assert!(b.pages.draw(page("1")).is_ok());
        assert!(b.pages.draw(page("boom")).is_err());
        b.pages.0.stop.store(true, Ordering::SeqCst);
        assert_eq!(b.pages.draw(page("2")).unwrap_err(), RenderError::Stopped);
    }

    /// A command that draws a page and exits leaves no browser behind.
    #[test]
    fn without_a_viewer_the_browser_has_ended_when_the_page_is_done() {
        let b = bench(None, LONG);
        b.pages.0.state.lock().wake = None;
        for name in ["1", "2"] {
            assert!(b.pages.draw(page(name)).is_ok());
            assert_eq!(b.alive.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn a_drawer_that_panics_is_reported_and_replaced() {
        let b = bench(None, LONG);
        let ticket = b.pages.ask("a", page("boom"));
        b.wait();
        let error = done(b.pages.take("a", ticket)).unwrap_err();
        assert!(error.to_string().contains("unexpectedly"), "{error}");
        let ticket = b.pages.ask("a", page("fine"));
        b.wait();
        assert!(done(b.pages.take("a", ticket)).is_ok());
    }

    #[test]
    fn nothing_is_drawn_after_the_stop() {
        let b = bench(None, LONG);
        b.pages.ask("a", page("1"));
        b.wait();
        b.pages.0.stop.store(true, Ordering::SeqCst);
        let ticket = b.pages.ask("a", page("2"));
        // The worker may end only now; the answer outlives it.
        while b.pages.0.state.lock().running {
            b.pages.0.asked.notify_all();
            std::thread::yield_now();
        }
        assert_eq!(
            done(b.pages.take("a", ticket)).unwrap_err(),
            RenderError::Stopped
        );
        assert_eq!(b.drawn.lock().len(), 1);
    }
}
