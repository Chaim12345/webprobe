//! DOM Invader: help to find DOM-based flaws by hand in the browser WebProbe
//! launches (#2147). A script in each page in scope watches where a marker
//! text, the canary, goes: the sources that hold it and the sinks it reaches.
//!
//! WebProbe talks to the browser over DevTools on a pipe, which only the two
//! of them hold. Nothing is passed to the browser and no thread runs unless
//! DOM Invader was on when the browser started.

#[cfg(unix)]
mod driver;
#[cfg(unix)]
mod pipe;
mod script;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use webprobe_core::net::Shared;
use webprobe_core::sync::Mutex;

#[cfg(unix)]
pub(crate) use pipe::drive;
pub use script::{SINKS, SOURCES};

/// The command-line switch that makes Chromium speak DevTools on the
/// descriptors 3 and 4 it is started with.
pub(crate) const PIPE_FLAG: &str = "--remote-debugging-pipe";

/// With a DevTools connection Chromium tells pages that it is driven by a
/// program (`navigator.webdriver`), and sites that look for robots then
/// behave differently. A person drives this browser, so that is switched off.
pub(crate) const NOT_A_ROBOT_FLAG: &str = "--disable-blink-features=AutomationControlled";

/// Whether this build can connect to the browser it starts. On Windows the
/// pipe is passed in another way, which is not written yet.
pub const SUPPORTED: bool = cfg!(unix);

/// The pages kept, and the results kept for one page.
#[cfg(unix)]
const MAX_VISITS: usize = 200;
#[cfg(unix)]
const MAX_FINDINGS: usize = 500;

/// What the user chose.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    pub on: bool,
    /// The marker text to follow. See [`valid_canary`].
    pub canary: String,
}

/// A canary is 4 to 64 letters, digits, `-` or `_`: it has to pass through
/// an address unchanged, and it is written into the script as it is.
pub fn valid_canary(text: &str) -> bool {
    (4..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A new canary: eight random lowercase letters and digits, which no page
/// has by chance.
pub fn new_canary() -> String {
    use rand::Rng;
    const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..8)
        .map(|_| LETTERS[rng.gen_range(0..LETTERS.len())] as char)
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A place the page can read that holds the canary.
    Source,
    /// A call that took a value with the canary in it.
    Sink,
}

/// One place the canary was seen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub kind: Kind,
    /// The source or sink, as in [`SOURCES`] and [`SINKS`].
    pub name: String,
    /// The text around the canary: at most 400 characters of the value.
    pub value: String,
    /// Where `value` starts in the whole value, and how long that is.
    pub offset: usize,
    pub length: usize,
    /// The document the script ran in: the page, or a frame of it.
    pub frame_url: String,
    /// The call stack, innermost first. Empty for a source that only holds
    /// the canary, and when the page formats its own stacks.
    pub stack: String,
    pub at_ms: u64,
}

/// One page loaded in a tab, with what was found on it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Visit {
    pub id: u64,
    /// The address in the tab's address bar.
    pub url: String,
    pub at_ms: u64,
    pub findings: Vec<Finding>,
    /// The script stopped reporting: it sends at most 300 results a document.
    pub cut_short: bool,
    /// Messages that did not come from WebProbe's script: the page called
    /// the reporting function itself. They are counted and never shown as
    /// results.
    pub forged: u64,
    /// The page had loaded before it could be watched: the browser opened
    /// the tab directly on its address. Reloading it makes it watched.
    pub missed: bool,
    /// Reports of the script that were left out: they came from a document
    /// WebProbe had not checked (one that was open before DOM Invader was
    /// switched on, or that came back with the Back button), or did not
    /// hold together.
    pub not_taken: u64,
}

/// Everything found since the start or the last [`clear`], newest page last.
#[derive(Clone, Debug, Default)]
pub struct Results {
    pub visits: VecDeque<Visit>,
    #[cfg(unix)]
    next_id: u64,
}

#[cfg(unix)]
impl Results {
    /// The visit `id`, or a new one of `url` when `id` is none or was dropped.
    fn visit(&mut self, id: Option<u64>, url: &str) -> &mut Visit {
        let at = id.and_then(|id| self.visits.iter().position(|v| v.id == id));
        let at = at.unwrap_or_else(|| {
            if self.visits.len() >= MAX_VISITS {
                self.visits.pop_front();
            }
            self.next_id += 1;
            self.visits.push_back(Visit {
                id: self.next_id,
                url: url.to_string(),
                at_ms: webprobe_core::util::now_millis(),
                ..Visit::default()
            });
            self.visits.len() - 1
        });
        &mut self.visits[at]
    }
}

/// What a running connection is told.
#[cfg(unix)]
pub(crate) enum Input {
    /// One DevTools message from the browser.
    Message(Vec<u8>),
    /// The browser closed its end.
    Closed,
    /// The settings changed.
    Settings,
    /// A command of a test's own, written to the browser as it is.
    #[cfg(test)]
    Raw(String),
}

#[derive(Default)]
pub(crate) struct State {
    settings: Mutex<Settings>,
    results: Mutex<Results>,
    /// Goes up with every change of `results`.
    revision: AtomicU64,
    /// Browsers connected now.
    connected: AtomicUsize,
    /// The last document that was found in scope and is watched.
    watching: Mutex<String>,
    /// The connections, to tell them of new settings.
    #[cfg(unix)]
    links: Mutex<Vec<std::sync::mpsc::Sender<Input>>>,
}

webprobe_core::net::tool_slot!(
    /// DOM Invader's settings and results.
    pub(crate) Slot(State)
);

pub(crate) fn slot(shared: &Shared) -> Slot {
    shared.tool_state.get_or_insert()
}

/// The settings in force.
pub fn settings(shared: &Shared) -> Settings {
    slot(shared).settings.lock().clone()
}

/// Put `settings` in force. A browser that is connected follows at once; one
/// that was started while DOM Invader was off has no connection and has to be
/// started again.
pub fn set(shared: &Shared, settings: Settings) {
    let slot = slot(shared);
    {
        let mut now = slot.settings.lock();
        if *now == settings {
            return;
        }
        *now = settings;
    }
    #[cfg(unix)]
    (slot.links.lock()).retain(|link| link.send(Input::Settings).is_ok());
}

/// What the view shows about the connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// Browsers connected now.
    pub connected: usize,
    /// The last document found in scope, which the script watches.
    pub watching: String,
}

pub fn status(shared: &Shared) -> Status {
    let slot = slot(shared);
    Status {
        connected: slot.connected.load(Ordering::Relaxed),
        watching: slot.watching.lock().clone(),
    }
}

/// A number that changes whenever the results do.
pub fn revision(shared: &Shared) -> u64 {
    slot(shared).revision.load(Ordering::Relaxed)
}

/// A copy of the results.
pub fn results(shared: &Shared) -> Results {
    slot(shared).results.lock().clone()
}

/// Forget all results.
pub fn clear(shared: &Shared) {
    let slot = slot(shared);
    slot.results.lock().visits.clear();
    slot.revision.fetch_add(1, Ordering::Relaxed);
}

/// The frames of `stack` that belong to the page, innermost first: without
/// the first line, which only says "Error", and without the frames of
/// WebProbe's own script.
pub fn page_frames(stack: &str) -> Vec<&str> {
    stack
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix("at "))
        .filter(|frame| !frame.contains(script::SOURCE_NAME))
        .collect()
}

#[cfg(all(test, unix))]
mod live_tests;
#[cfg(all(test, unix))]
mod tests;
