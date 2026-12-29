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
    /// Also report a sink that is given an element where it expects text:
    /// the sign of DOM clobbering. Off by default.
    pub clobbering: bool,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Kind {
    /// A place the page can read that holds the canary.
    Source,
    /// A call that took a value with the canary in it.
    Sink,
    /// `Object.prototype` got a property with the canary in its name or
    /// value: the page can be made to pollute the prototype.
    Pollution,
    /// A sink took the value of a property that only `Object.prototype`
    /// had, in a run of [`look_for_gadgets`].
    Gadget,
    /// A sink was given an element, or a list of elements, where it expects
    /// text: a name the page read was an element of the document.
    Clobber,
}

/// The property names [`look_for_gadgets`] puts on `Object.prototype`: names
/// that scripts often read from an options object without asking whether
/// the object has them itself.
pub const GADGET_NAMES: &[&str] = &[
    "action",
    "allowedTags",
    "attributes",
    "baseURL",
    "baseUrl",
    "body",
    "callback",
    "cdn",
    "className",
    "code",
    "content",
    "context",
    "data",
    "dataType",
    "defaultValue",
    "domain",
    "endpoint",
    "errorPage",
    "file",
    "host",
    "hostname",
    "href",
    "html",
    "id",
    "innerHTML",
    "jsonp",
    "link",
    "location",
    "markup",
    "message",
    "name",
    "onerror",
    "onload",
    "origin",
    "path",
    "prefix",
    "redirect",
    "redirectUrl",
    "returnUrl",
    "script",
    "scriptUrl",
    "selector",
    "sequence",
    "source",
    "src",
    "srcdoc",
    "style",
    "tag",
    "target",
    "template",
    "text",
    "title",
    "transport_url",
    "type",
    "uri",
    "url",
    "value",
    "view",
];

/// What stands between the canary and the property's name in the value a
/// gadget run gives a property.
pub const GADGET_MARK: &str = "-gadget-";

/// One place the canary was seen.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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

/// What a web message carried.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum DataKind {
    /// A string.
    #[default]
    Text,
    /// A value that is shown, and can be sent again, as JSON.
    Json,
    /// Something that is neither (a function's result, a cycle): not shown.
    Other,
}

/// Which parts of a message the page's handlers read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Read {
    pub data: bool,
    /// Where the message comes from. A handler that uses the data without
    /// reading this trusts every sender.
    pub origin: bool,
    pub source: bool,
}

/// A web message a watched document got (`postMessage`).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Message {
    /// The name [`resend`] knows the message by.
    pub key: u64,
    /// At most 4000 characters of the data, as text or as JSON.
    pub data: String,
    pub length: usize,
    pub kind: DataKind,
    /// The origin of the sender, as the browser gave it.
    pub origin: String,
    /// Which window sent it, seen from the one that got it.
    pub source: String,
    /// The browser delivered it. False for one a script made up, which is
    /// what [`resend`] does.
    pub trusted: bool,
    /// The message handlers the page had when it arrived.
    pub listeners: u32,
    /// None until the handlers have run.
    pub read: Option<Read>,
    /// The document that got it: the page, or a frame of it.
    pub frame_url: String,
    pub at_ms: u64,
}

/// One page loaded in a tab, with what was found on it.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Visit {
    pub id: u64,
    /// The address in the tab's address bar.
    pub url: String,
    pub at_ms: u64,
    pub findings: Vec<Finding>,
    /// The web messages its documents got, oldest first.
    pub messages: Vec<Message>,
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
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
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
    /// Load the page of the visit again with [`GADGET_NAMES`] on
    /// `Object.prototype`.
    Gadgets(u64),
    /// Send the message `key` again, changed.
    Resend {
        key: u64,
        data: String,
        kind: DataKind,
        origin: String,
    },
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
    /// Why the last [`resend`] did nothing; empty when it went out.
    notice: Mutex<String>,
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

/// Send the message `key` to its document again, with other `data` and as if
/// from `origin`. The page gets it as an event a script made (`isTrusted` is
/// false), which is the one thing a handler can tell it by. Nothing is sent
/// when the document is gone; [`resend_notice`] then says so.
pub fn resend(shared: &Shared, key: u64, data: &str, kind: DataKind, origin: &str) {
    let slot = slot(shared);
    let problem = match kind {
        DataKind::Json if serde_json::from_str::<serde_json::Value>(data).is_err() => {
            "The data is not JSON."
        }
        DataKind::Other => "This message cannot be sent again.",
        _ if origin.contains(['\r', '\n']) => "The origin is not one line.",
        _ if !SUPPORTED || slot.connected.load(Ordering::Relaxed) == 0 => {
            "Not connected to a browser."
        }
        _ => "",
    };
    *slot.notice.lock() = problem.to_string();
    slot.revision.fetch_add(1, Ordering::Relaxed);
    #[cfg(unix)]
    if problem.is_empty() {
        (slot.links.lock()).retain(|link| {
            let input = Input::Resend {
                key,
                data: data.to_string(),
                kind,
                origin: origin.to_string(),
            };
            link.send(input).is_ok()
        });
    }
    #[cfg(not(unix))]
    let _ = key;
}

/// Load the page of `visit` again, once, with each of [`GADGET_NAMES`] as a
/// property of `Object.prototype` that holds the canary and its own name. A
/// sink that then takes such a value is a gadget: a place where a polluted
/// prototype ends in a dangerous call. This sends the page's request again,
/// so it is only done when asked for.
pub fn look_for_gadgets(shared: &Shared, visit: u64) {
    let slot = slot(shared);
    let connected = SUPPORTED && slot.connected.load(Ordering::Relaxed) > 0;
    *slot.notice.lock() = if connected {
        ""
    } else {
        "Not connected to a browser."
    }
    .to_string();
    slot.revision.fetch_add(1, Ordering::Relaxed);
    #[cfg(unix)]
    if connected {
        (slot.links.lock()).retain(|link| link.send(Input::Gadgets(visit)).is_ok());
    }
    #[cfg(not(unix))]
    let _ = visit;
}

/// Why the last [`resend`] or [`look_for_gadgets`] did nothing; empty when
/// it went out.
pub fn resend_notice(shared: &Shared) -> String {
    slot(shared).notice.lock().clone()
}

/// A number that changes whenever the results do.
pub fn revision(shared: &Shared) -> u64 {
    slot(shared).revision.load(Ordering::Relaxed)
}

/// A copy of the results.
pub fn results(shared: &Shared) -> Results {
    slot(shared).results.lock().clone()
}

/// The results as a value that can be kept in a file: what [`restore`]
/// takes. Null when there are none, so that nothing is written for a
/// project that never used DOM Invader.
pub fn saved(shared: &Shared) -> serde_json::Value {
    let slot = slot(shared);
    let results = slot.results.lock();
    if results.visits.is_empty() {
        return serde_json::Value::Null;
    }
    serde_json::to_value(&*results).unwrap_or_default()
}

/// Put back results that [`saved`] gave, in place of those there are. A
/// value that does not read (another version's, or a changed file) leaves
/// none. Messages that were saved cannot be sent again: their documents
/// are gone.
pub fn restore(shared: &Shared, saved: &serde_json::Value) {
    let slot = slot(shared);
    let mut read: Results = serde_json::from_value(saved.clone()).unwrap_or_default();
    while read.visits.len() > MAX_VISITS_KEPT {
        read.visits.pop_front();
    }
    // A new page must not take the number of one that was saved.
    #[cfg(unix)]
    {
        read.next_id = read.visits.iter().map(|v| v.id).max().unwrap_or(0);
    }
    *slot.results.lock() = read;
    slot.revision.fetch_add(1, Ordering::Relaxed);
}

/// The pages [`restore`] takes at most, as many as are kept while running.
const MAX_VISITS_KEPT: usize = 200;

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
