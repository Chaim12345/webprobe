//! The DevTools conversation with one launched browser: which documents are
//! watched, and what is taken from the messages the script sends.
//!
//! The driver only turns messages into commands, so it runs the same over a
//! pipe and in a test without a browser.
//!
//! A report is taken only when the browser itself says it comes from a
//! document the driver checked: the request for it was held, its address was
//! in scope, and the script context that reports was made for that document.
//! What a report says about its own origin is never enough.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};

use serde_json::{Value, json};
use webprobe_core::net::Shared;

use super::script::{self, Names};
use super::{DataKind, Finding, Kind, MAX_FINDINGS, Message, Read, SINKS, SOURCES, Settings, Slot};

/// The addresses of documents found in scope that a session remembers.
const MAX_ALLOWED: usize = 64;
/// The held requests in scope that may wait for their document at a time.
const MAX_APPROVED: usize = 256;
/// The web messages kept for one page, and those that can be sent again.
const MAX_MESSAGES: usize = 200;
const MAX_KNOWN_MESSAGES: usize = 2000;
/// The calls of the reporting function by a page itself that are counted for
/// one page before WebProbe stops listening to that tab.
pub(crate) const MAX_FORGED: u64 = 1000;
/// The longest stack and frame address kept.
const MAX_STACK: usize = 6000;
const MAX_URL: usize = 2000;

/// A script the driver added to a session.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Added {
    /// The one every document gets.
    Watcher,
    /// One that names addresses in scope.
    Allow,
    /// The one of a gadget run, for one load of the page.
    Gadgets,
}

/// A page or a frame the driver is attached to.
#[derive(Default)]
struct Session {
    /// The session of the page this frame is in, when it is a frame that
    /// runs in a process of its own.
    parent: Option<String>,
    /// The address of the top document, for a page.
    url: String,
    /// The visit that results of this page go to, once there is one.
    visit: Option<u64>,
    /// The watching script installed now, as DevTools names it.
    watcher: Option<String>,
    /// The addresses this session's documents are told are in scope, oldest
    /// first, each with its script once DevTools has named it.
    allowed: Vec<(String, Option<String>)>,
    /// A gadget run: its script once DevTools has named it, and whether the
    /// page it was for has loaded, so that the script can go.
    gadgets: Option<(Option<String>, bool)>,
    /// The script contexts alive in this session, each with its frame and
    /// the origin the browser gave it. A context is forgotten when its
    /// frame loads another document.
    contexts: HashMap<i64, (String, String)>,
    /// The frames that got a script context since they last showed a new
    /// document. One more context for such a frame is ahead of its
    /// document: the browser makes it before it says which document it is
    /// (a page that comes back with the Back button).
    started: HashSet<String>,
    /// The contexts that are ahead of their document.
    ahead: HashSet<i64>,
    /// The frames whose document was last reported in this session.
    frames: HashSet<String>,
}

/// A frame's document, as the browser reported it.
struct Document {
    /// Without the `#fragment`.
    url: String,
    /// The request for it was held and its address was in scope. An empty
    /// frame has no request: it is checked when its holder is.
    checked: bool,
    /// For an empty frame (`about:blank`, `about:srcdoc`): the address of
    /// the document that holds it, which is the one its content belongs to.
    holder: Option<String>,
    /// The name the browser gave this load of the document.
    loader: String,
}

/// The documents remembered after a frame has left them, for when one comes
/// back with the Back button.
const MAX_LEFT: usize = 32;
/// The reports held back at a time while the browser has not yet said which
/// document they belong to.
const MAX_HELD: usize = 100;

/// Whether `url` is the address of a frame without a document of its own.
fn empty(url: &str) -> bool {
    matches!(url, "about:blank" | "about:srcdoc")
}

pub(crate) struct Driver {
    shared: Weak<Shared>,
    slot: Slot,
    names: Names,
    settings: Settings,
    sessions: HashMap<String, Session>,
    /// Frames with a held request that was in scope: the address asked for.
    approved: HashMap<String, String>,
    /// The document each frame shows.
    documents: HashMap<String, Document>,
    /// Documents frames have left, by the name the browser gave each load,
    /// oldest first. The browser keeps some alive and shows them again.
    left: std::collections::VecDeque<(String, Document)>,
    /// Reports of contexts that are ahead of their document: the session,
    /// the context and what was sent.
    held: Vec<(String, i64, String)>,
    /// The web messages that can be sent again: the key, the session, the
    /// script context that got it, and the number the script gave it.
    messages: std::collections::VecDeque<(u64, String, i64, u64)>,
    next_message: u64,
    /// Commands whose answer names a script: the id, the session, the kind
    /// and, for [`Added::Allow`], the address.
    adding: HashMap<u64, (String, Added, String)>,
    next: u64,
    send: Box<dyn FnMut(String) + Send>,
}

fn random_hex() -> String {
    format!("{:032x}", rand::random::<u128>())
}

/// `url` without its `#fragment`.
fn without_fragment(url: &str) -> &str {
    url.split('#').next().unwrap_or(url)
}

/// The scheme, host and port of `url`: what stands before its path.
fn origin(url: &str) -> &str {
    let start = url.find("://").map_or(0, |at| at + 3);
    let end = url[start..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |at| start + at);
    &url[..end]
}

/// At most `max` bytes of `text`, cut at a character.
fn capped(text: &str, max: usize) -> String {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// Add `new` unless it is there already. A source that the page read, which
/// has a stack, takes the place of the same source seen only holding the
/// canary.
fn add(findings: &mut Vec<Finding>, new: Finding) {
    let same = |old: &Finding| {
        (old.kind, &old.name, &old.value, &old.frame_url)
            == (new.kind, &new.name, &new.value, &new.frame_url)
    };
    if let Some(old) = (findings.iter_mut()).find(|old| same(old) && old.stack.is_empty()) {
        if !new.stack.is_empty() {
            old.stack = new.stack;
        }
    } else if new.stack.is_empty() && findings.iter().any(same) {
        // Read already, with a stack: holding it says nothing new.
    } else if !findings
        .iter()
        .any(|old| same(old) && old.stack == new.stack)
        && findings.len() < MAX_FINDINGS
    {
        findings.push(new);
    }
}

/// What a call of the reporting function turned out to be.
enum Report {
    /// Without the secret: the page called the function itself.
    Forged,
    /// From the script, but in a document the driver had not checked, or
    /// with content that does not hold.
    NotTaken,
    /// A result, and whether the script says it is its last.
    Finding(Finding, bool),
    /// A web message the document got, with the number the script gave it.
    Message(Message, u64),
    /// What the page's handlers read of the message with that number.
    Handled(u64, Read),
}

impl Driver {
    /// A driver that writes its commands with `send`. Nothing is sent
    /// before [`Driver::apply_settings`].
    pub(crate) fn new(shared: &Arc<Shared>, send: Box<dyn FnMut(String) + Send>) -> Driver {
        Driver {
            shared: Arc::downgrade(shared),
            slot: super::slot(shared),
            names: Names {
                binding: format!("wp{}", random_hex()),
                secret: random_hex(),
                signal: format!("wp{}", random_hex()),
            },
            settings: Settings::default(),
            sessions: HashMap::new(),
            approved: HashMap::new(),
            documents: HashMap::new(),
            left: std::collections::VecDeque::new(),
            held: Vec::new(),
            messages: std::collections::VecDeque::new(),
            next_message: 0,
            adding: HashMap::new(),
            next: 0,
            send,
        }
    }

    /// The names of this connection, which a test needs to stand in for the
    /// browser.
    #[cfg(test)]
    pub(crate) fn names(&self) -> &Names {
        &self.names
    }

    fn call(&mut self, session: Option<&str>, method: &str, params: Value) -> u64 {
        self.next += 1;
        let mut message = json!({"id": self.next, "method": method, "params": params});
        if let Some(session) = session {
            message["sessionId"] = session.into();
        }
        (self.send)(message.to_string());
        self.next
    }

    /// Add `source` to the scripts new documents of `session` run.
    fn add_script(&mut self, session: &str, kind: Added, url: &str, source: String) {
        let params = json!({"source": source});
        let id = self.call(
            Some(session),
            "Page.addScriptToEvaluateOnNewDocument",
            params,
        );
        (self.adding).insert(id, (session.to_string(), kind, url.to_string()));
    }

    fn remove_script(&mut self, session: &str, identifier: &str) {
        let params = json!({"identifier": identifier});
        self.call(
            Some(session),
            "Page.removeScriptToEvaluateOnNewDocument",
            params,
        );
    }

    /// Attach to every page, now and later, or let go of them all. A new
    /// page waits until [`Driver::attached`] has set it up.
    fn attach_all(&mut self, on: bool) {
        let params = json!({"autoAttach": on, "waitForDebuggerOnStart": on, "flatten": true});
        self.call(None, "Target.setAutoAttach", params);
    }

    /// Take the settings in force. Off, the driver lets go of every page,
    /// which removes the scripts and the reporting function with it: the
    /// connection then costs nothing but an idle pipe.
    pub(crate) fn apply_settings(&mut self) {
        let new = self.slot.settings.lock().clone();
        let was_on = self.settings.on;
        let canary_changed =
            (&self.settings.canary, self.settings.clobbering) != (&new.canary, new.clobbering);
        self.settings = new;
        let on = self.settings.on && super::valid_canary(&self.settings.canary);
        self.settings.on = on;
        if on && !was_on {
            self.attach_all(true);
        } else if !on && was_on {
            self.attach_all(false);
            self.sessions.clear();
            self.approved.clear();
            self.documents.clear();
            self.left.clear();
            self.held.clear();
            self.adding.clear();
        } else if on && canary_changed {
            // New documents follow the new canary.
            let all: Vec<String> = self.sessions.keys().cloned().collect();
            for session in all {
                let old = self
                    .sessions
                    .get_mut(&session)
                    .and_then(|s| s.watcher.take());
                if let Some(old) = old {
                    self.remove_script(&session, &old);
                }
                let source =
                    script::build(&self.names, &self.settings.canary, self.settings.clobbering);
                self.add_script(&session, Added::Watcher, "", source);
            }
        }
    }

    fn in_scope(&self, url: &str) -> bool {
        (self.shared.upgrade()).is_some_and(|shared| shared.scope.lock().in_scope(url))
    }

    /// The session of the page that `session` is in.
    fn page_of(&self, session: &str) -> String {
        let mut at = session.to_string();
        for _ in 0..16 {
            match self.sessions.get(&at).and_then(|s| s.parent.clone()) {
                Some(parent) if self.sessions.contains_key(&parent) => at = parent,
                _ => break,
            }
        }
        at
    }

    /// One message from the browser.
    pub(crate) fn message(&mut self, raw: &[u8]) {
        let Ok(message) = serde_json::from_slice::<Value>(raw) else {
            return;
        };
        let session = message["sessionId"].as_str().map(str::to_string);
        if let Some(id) = message["id"].as_u64() {
            if let Some((session, kind, url)) = self.adding.remove(&id) {
                self.script_added(&session, kind, &url, &message["result"]["identifier"]);
            }
            return;
        }
        let params = &message["params"];
        match (message["method"].as_str().unwrap_or(""), session) {
            ("Target.attachedToTarget", parent) => self.attached(parent, params),
            ("Target.detachedFromTarget", _) => {
                if let Some(id) = params["sessionId"].as_str()
                    && let Some(gone) = self.sessions.remove(id)
                {
                    for frame in gone.frames {
                        self.documents.remove(&frame);
                        self.approved.remove(&frame);
                    }
                    self.adding.retain(|_, (session, _, _)| session != id);
                }
            }
            ("Fetch.requestPaused", Some(session)) => self.paused(&session, params),
            ("Page.frameNavigated", Some(session)) => self.navigated(&session, &params["frame"]),
            ("Page.frameDetached", Some(session)) => {
                // A frame that moves to a process of its own stays known.
                if params["reason"] != "swap"
                    && let Some(frame) = params["frameId"].as_str()
                {
                    self.documents.remove(frame);
                    self.approved.remove(frame);
                    if let Some(state) = self.sessions.get_mut(&session) {
                        state.frames.remove(frame);
                    }
                }
            }
            ("Runtime.executionContextCreated", Some(session)) => {
                let context = &params["context"];
                let frame = context["auxData"]["frameId"].as_str();
                // The page's own context, not one of an extension.
                if let (Some(id), Some(frame), Some(true), Some(state)) = (
                    context["id"].as_i64(),
                    frame,
                    context["auxData"]["isDefault"].as_bool(),
                    self.sessions.get_mut(&session),
                ) {
                    let from = context["origin"].as_str().unwrap_or("").to_string();
                    if !state.started.insert(frame.to_string()) {
                        state.ahead.insert(id);
                    }
                    state.contexts.insert(id, (frame.to_string(), from));
                }
            }
            ("Runtime.executionContextDestroyed", Some(session)) => {
                if let (Some(id), Some(state)) = (
                    params["executionContextId"].as_i64(),
                    self.sessions.get_mut(&session),
                ) {
                    state.contexts.remove(&id);
                    state.ahead.remove(&id);
                }
            }
            ("Runtime.executionContextsCleared", Some(session)) => {
                if let Some(state) = self.sessions.get_mut(&session) {
                    state.contexts.clear();
                    state.ahead.clear();
                }
            }
            ("Runtime.bindingCalled", Some(session))
                if params["name"].as_str() == Some(self.names.binding.as_str()) =>
            {
                let context = params["executionContextId"].as_i64();
                let payload = params["payload"].as_str().unwrap_or("");
                // Not judged by the document the frame still shows.
                let ahead = (self.sessions.get(&session).zip(context))
                    .is_some_and(|(state, context)| state.ahead.contains(&context));
                if !ahead {
                    self.reported(&session, context, payload);
                } else if self.held.len() < MAX_HELD {
                    (self.held).push((session, context.unwrap_or(0), payload.to_string()));
                }
            }
            _ => {}
        }
    }

    fn script_added(&mut self, session: &str, kind: Added, url: &str, identifier: &Value) {
        let (Some(new), Some(state)) = (identifier.as_str(), self.sessions.get_mut(session)) else {
            return;
        };
        let old = match kind {
            Added::Watcher => state.watcher.replace(new.to_string()),
            Added::Gadgets => match state.gadgets.as_mut() {
                // The page has loaded already: the script is not needed.
                Some((_, true)) | None => {
                    state.gadgets = None;
                    Some(new.to_string())
                }
                Some((script, false)) => script.replace(new.to_string()),
            },
            Added::Allow => match state.allowed.iter_mut().find(|(known, _)| known == url) {
                Some((_, script)) => script.replace(new.to_string()),
                // The address was dropped while the answer was on its way.
                None => Some(new.to_string()),
            },
        };
        if let Some(old) = old {
            self.remove_script(session, &old);
        }
    }

    /// A page, a frame in a process of its own, or something else (a worker)
    /// was attached and may be waiting to start.
    fn attached(&mut self, parent: Option<String>, params: &Value) {
        let Some(session) = params["sessionId"].as_str() else {
            return;
        };
        let kind = params["targetInfo"]["type"].as_str().unwrap_or("");
        if !self.settings.on || !matches!(kind, "page" | "iframe") {
            // Not ours to watch: let it run, and let go of it.
            self.call(Some(session), "Runtime.runIfWaitingForDebugger", json!({}));
            self.call(
                parent.as_deref(),
                "Target.detachFromTarget",
                json!({"sessionId": session}),
            );
            return;
        }
        let url = (params["targetInfo"]["url"].as_str().unwrap_or("")).to_string();
        // A tab that shows a page already has loaded it before anything
        // could be set up: it was open when DOM Invader was switched on, or
        // the browser opened it on an address ("Open link in new tab").
        // That document is not watched, and it is not asked for a second
        // time: a link may work only once. The page's row says so.
        let missed =
            kind == "page" && url.starts_with("http") && self.in_scope(without_fragment(&url));
        // A frame that got a process of its own: its request was held in
        // the page's session, and its document starts here.
        let frame = params["targetInfo"]["targetId"].as_str().unwrap_or("");
        let expected = self.approved.get(frame).cloned();
        let state = Session {
            parent,
            url: url.clone(),
            ..Session::default()
        };
        self.sessions.insert(session.to_string(), state);
        // The scripts only run reliably with the Page domain on, and their
        // reports only arrive with the Runtime domain on.
        self.call(Some(session), "Page.enable", json!({}));
        self.call(Some(session), "Runtime.enable", json!({}));
        // The reporting function has to be there before a document is asked
        // for: given later, it reaches the next document only after its
        // start.
        let name = json!({"name": self.names.binding});
        self.call(Some(session), "Runtime.addBinding", name);
        let source = script::build(&self.names, &self.settings.canary, self.settings.clobbering);
        self.add_script(session, Added::Watcher, "", source);
        if let Some(expected) = expected {
            self.allow(session, &expected);
        }
        let session = Some(session);
        // Documents only: nothing else a page loads is held or looked at.
        let documents =
            json!({"patterns": [{"resourceType": "Document", "requestStage": "Request"}]});
        self.call(session, "Fetch.enable", documents);
        // Frames in a process of their own, and what must be let go again.
        let children = json!({"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true});
        self.call(session, "Target.setAutoAttach", children);
        self.call(session, "Runtime.runIfWaitingForDebugger", json!({}));
        if missed {
            let slot = self.slot.clone();
            let row = {
                let mut results = slot.results.lock();
                let visit = results.visit(None, &url);
                visit.missed = true;
                visit.id
            };
            // What this page still sends is counted on the same row.
            if let Some(state) = session.and_then(|id| self.sessions.get_mut(id)) {
                state.visit = Some(row);
            }
            slot.revision.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Tell the documents of `session` at `url` that they are in scope: a
    /// script that runs after the watching one and wakes it.
    fn allow(&mut self, session: &str, url: &str) {
        let Some(state) = self.sessions.get_mut(session) else {
            return;
        };
        if state.allowed.iter().any(|(known, _)| known == url) {
            return;
        }
        state.allowed.push((url.to_string(), None));
        let dropped = (state.allowed.len() > MAX_ALLOWED).then(|| state.allowed.remove(0));
        if let Some((_, Some(old))) = dropped {
            self.remove_script(session, &old);
        }
        let source = script::allow(&self.names, &[url.to_string()]);
        self.add_script(session, Added::Allow, url, source);
    }

    /// No document of `session` at `url` is told it is in scope any more.
    fn disallow(&mut self, session: &str, url: &str) {
        let Some(state) = self.sessions.get_mut(session) else {
            return;
        };
        if let Some(at) = state.allowed.iter().position(|(known, _)| known == url)
            && let (_, Some(old)) = state.allowed.remove(at)
        {
            self.remove_script(session, &old);
        }
    }

    /// A document is about to be requested. In scope, the frame is told so
    /// before the request goes on.
    fn paused(&mut self, session: &str, params: &Value) {
        let url = without_fragment(params["request"]["url"].as_str().unwrap_or("")).to_string();
        let frame = params["frameId"].as_str().unwrap_or("").to_string();
        // The document may start in this session or, for a frame with a
        // process of its own, in another of the same page.
        let page = self.page_of(session);
        let same_page: Vec<String> = (self.sessions.keys())
            .filter(|other| self.page_of(other) == page)
            .cloned()
            .collect();
        let in_scope = self.settings.on && self.in_scope(&url);
        for other in same_page {
            if in_scope {
                self.allow(&other, &url);
            } else {
                self.disallow(&other, &url);
            }
        }
        if in_scope {
            *self.slot.watching.lock() = capped(&url, MAX_URL);
            // A request that never becomes a document (a download) stays
            // here; they are not kept without end.
            if self.approved.len() >= MAX_APPROVED {
                self.approved.clear();
            }
            self.approved.insert(frame, url);
        } else {
            self.approved.remove(&frame);
        }
        let id = params["requestId"].clone();
        self.call(
            Some(session),
            "Fetch.continueRequest",
            json!({"requestId": id}),
        );
    }

    /// A frame shows a new document.
    fn navigated(&mut self, session: &str, frame: &Value) {
        let (Some(id), Some(state)) = (frame["id"].as_str(), self.sessions.get_mut(session)) else {
            return;
        };
        let url = frame["url"].as_str().unwrap_or("");
        let loader = frame["loaderId"].as_str().unwrap_or("").to_string();
        // A document the frame showed before and the browser kept alive:
        // the browser names the same load again. Its context was made anew
        // just before, and is this document's.
        let back = (self.left.iter()).position(|(known, _)| !loader.is_empty() && *known == loader);
        // The contexts of the document before it are not this document's.
        let ahead = std::mem::take(&mut state.ahead);
        state
            .contexts
            .retain(|context, (of, _)| of != id || back.is_some() && ahead.contains(context));
        let returned: Vec<i64> = (ahead.iter().copied())
            .filter(|context| state.contexts.contains_key(context))
            .collect();
        state.started.remove(id);
        if !returned.is_empty() {
            state.started.insert(id.to_string());
        }
        state.frames.insert(id.to_string());
        // A frame inside the page has a parent; the page itself has none.
        let mut over = None;
        if frame["parentId"].is_null() {
            let fragment = frame["urlFragment"].as_str().unwrap_or("");
            state.url = format!("{url}{fragment}");
            state.visit = None;
            // A gadget run is for this one load.
            over = match state.gadgets.take() {
                Some((Some(script), _)) => Some(script),
                Some((None, _)) => {
                    state.gadgets = Some((None, true));
                    None
                }
                None => None,
            };
        }
        if let Some(script) = over {
            self.remove_script(session, &script);
        }
        let mut checked = self.approved.remove(id).as_deref() == Some(url);
        let mut holder = None;
        if let Some(at) = back
            && let Some((_, before)) = self.left.remove(at)
        {
            checked = before.checked && before.url == url;
            holder = before.holder;
        }
        // An empty frame is asked for from nowhere. Its content is written
        // by the document that holds it, so it is that document's.
        if empty(url)
            && let Some(parent) = frame["parentId"].as_str()
            && let Some(around) = self.documents.get(parent)
        {
            checked = around.checked;
            holder = Some(around.holder.clone().unwrap_or_else(|| around.url.clone()));
        }
        let document = Document {
            url: url.to_string(),
            checked,
            holder,
            loader,
        };
        // The document the frame leaves may come back.
        if let Some(before) = self.documents.insert(id.to_string(), document)
            && !before.loader.is_empty()
        {
            if self.left.len() >= MAX_LEFT {
                self.left.pop_front();
            }
            self.left.push_back((before.loader.clone(), before));
        }
        // What the document's context sent before the browser named the
        // document. The reporting function is on its window again, and is
        // taken off: the script that did so ran only at its first start.
        let held = std::mem::take(&mut self.held);
        for (from, context, payload) in held {
            if from == session && returned.contains(&context) {
                self.reported(session, Some(context), &payload);
            } else if from != session {
                self.held.push((from, context, payload));
            }
        }
        for context in returned {
            let tidy = format!("delete window[\"{}\"]", self.names.binding);
            let params = json!({"expression": tidy, "contextId": context});
            self.call(Some(session), "Runtime.evaluate", params);
        }
    }

    /// The reporting function was called in the script context `context` of
    /// `session` with `payload`.
    fn reported(&mut self, session: &str, context: Option<i64>, payload: &str) {
        let page = self.page_of(session);
        let (url, visit) = match self.sessions.get(&page) {
            Some(page) => (page.url.clone(), page.visit),
            None => return,
        };
        let report = self.read(session, context, payload);
        let slot = self.slot.clone();
        let mut results = slot.results.lock();
        let visit = results.visit(visit, &url);
        match report {
            Report::Forged => visit.forged += 1,
            Report::NotTaken => visit.not_taken += 1,
            Report::Finding(finding, last) => {
                visit.cut_short |= last;
                add(&mut visit.findings, finding);
            }
            Report::Message(mut message, number) => {
                if visit.messages.len() < MAX_MESSAGES {
                    self.next_message += 1;
                    message.key = self.next_message;
                    visit.messages.push(message);
                    if self.messages.len() >= MAX_KNOWN_MESSAGES {
                        self.messages.pop_front();
                    }
                    let from = (session.to_string(), context.unwrap_or(0));
                    (self.messages).push_back((self.next_message, from.0, from.1, number));
                }
            }
            Report::Handled(number, read) => {
                let from = (session, context.unwrap_or(0));
                let key = (self.messages.iter().rev())
                    .find(|(_, s, c, n)| (s.as_str(), *c, *n) == (from.0, from.1, number))
                    .map(|(key, ..)| *key);
                if let Some(message) = (visit.messages.iter_mut()).find(|m| Some(m.key) == key) {
                    message.read = Some(read);
                }
            }
        }
        let (id, flood) = (visit.id, visit.forged + visit.not_taken >= MAX_FORGED);
        drop(results);
        if flood {
            // A page that keeps calling is no longer listened to: nothing
            // more comes from this tab until DOM Invader is switched off
            // and on again.
            let same_page: Vec<String> = (self.sessions.keys())
                .filter(|other| self.page_of(other) == page)
                .cloned()
                .collect();
            for other in same_page {
                let name = json!({"name": self.names.binding});
                self.call(Some(&other), "Runtime.removeBinding", name);
            }
        }
        if let Some(page) = self.sessions.get_mut(&page) {
            page.visit = Some(id);
        }
        slot.revision.fetch_add(1, Ordering::Relaxed);
    }

    /// What a call of the reporting function is worth.
    fn read(&self, session: &str, context: Option<i64>, payload: &str) -> Report {
        let Some(body) = payload.strip_prefix(self.names.secret.as_str()) else {
            return Report::Forged;
        };
        // The browser says which context called. It has to be one made for
        // a document whose request was held and found in scope.
        let document = (self.sessions.get(session))
            .and_then(|state| state.contexts.get(&context?))
            .and_then(|(frame, from)| Some((self.documents.get(frame)?, from)))
            .filter(|(document, from)| {
                let address = document.holder.as_ref().unwrap_or(&document.url);
                // An empty frame can be filled by another site than the one
                // that holds it. The browser says whose script runs there.
                let own = document.holder.is_none() || origin(address) == from.as_str();
                document.checked && own && self.in_scope(address)
            })
            .map(|(document, _)| document);
        document
            .and_then(|document| self.parse(body, document))
            .unwrap_or(Report::NotTaken)
    }

    /// What a message of the script says about `document`. None when it
    /// does not hold: a name that is not known, a value without the canary,
    /// or an address the document cannot have.
    fn parse(&self, body: &str, document: &Document) -> Option<Report> {
        let message: Value = serde_json::from_str(body).ok()?;
        let number = |key: &str| message[key].as_u64().unwrap_or(0);
        let kind = message["k"].as_str()?;
        if kind == "handled" {
            let read = Read {
                data: number("d") == 1,
                origin: number("o") == 1,
                source: number("s") == 1,
            };
            return Some(Report::Handled(number("i"), read));
        }
        // A document can change its own address (`history.pushState`), but
        // never the site it is on, and it has to stay in scope.
        let frame_url = message["u"].as_str()?;
        let moved = without_fragment(frame_url) != document.url;
        if origin(frame_url) != origin(&document.url)
            || moved && !self.in_scope(without_fragment(frame_url))
        {
            return None;
        }
        let value = message["v"].as_str()?;
        let at_ms = webprobe_core::util::now_millis();
        if kind == "message" {
            let got = Message {
                key: 0,
                data: capped(value, 16_000),
                length: number("l") as usize,
                kind: match message["t"].as_str()? {
                    "text" => DataKind::Text,
                    "json" => DataKind::Json,
                    _ => DataKind::Other,
                },
                origin: capped(message["g"].as_str().unwrap_or(""), MAX_URL),
                source: capped(message["r"].as_str().unwrap_or(""), 40),
                trusted: number("w") == 1,
                listeners: number("h").min(9999) as u32,
                read: None,
                frame_url: capped(frame_url, MAX_URL),
                at_ms,
            };
            return Some(Report::Message(got, number("i")));
        }
        let name = message["n"].as_str()?;
        let gadget = format!("{}{}", self.settings.canary, super::GADGET_MARK);
        let kind = match kind {
            "sink" if SINKS.contains(&name) && value.contains(&gadget) => Kind::Gadget,
            "sink" if SINKS.contains(&name) => Kind::Sink,
            "source" if SOURCES.contains(&name) => Kind::Source,
            "pollution" if name == "Object.prototype" => Kind::Pollution,
            "clobber" if SINKS.contains(&name) && self.settings.clobbering => Kind::Clobber,
            _ => return None,
        };
        // An element that was given to a sink has no canary in it.
        if kind != Kind::Clobber && !value.contains(&self.settings.canary) {
            return None;
        }
        let finding = Finding {
            kind,
            name: name.to_string(),
            value: capped(value, 1600),
            offset: number("o") as usize,
            length: number("l") as usize,
            frame_url: capped(frame_url, MAX_URL),
            stack: capped(message["s"].as_str().unwrap_or(""), MAX_STACK),
            at_ms,
        };
        Some(Report::Finding(finding, number("m") == 1))
    }

    /// Load the page of `visit` again with the gadget script in place for
    /// that one load.
    pub(crate) fn look_for_gadgets(&mut self, visit: u64) {
        let page = (self.sessions.iter())
            .find(|(_, state)| state.visit == Some(visit) && state.parent.is_none())
            .map(|(session, _)| session.clone());
        let Some(session) = page else {
            *self.slot.notice.lock() =
                "The page is no longer in its tab. Load it again.".to_string();
            self.slot.revision.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if let Some(state) = self.sessions.get_mut(&session) {
            state.gadgets = Some((None, false));
        }
        let source = script::gadgets(&self.settings.canary);
        self.add_script(&session, Added::Gadgets, "", source);
        self.call(Some(&session), "Page.reload", json!({}));
    }

    /// Send the message `key` to its document again: an event with `data`
    /// that says it comes from `origin`. The document has to be the one
    /// that got the message, still there.
    pub(crate) fn resend(&mut self, key: u64, data: &str, kind: DataKind, origin: &str) {
        let Some((_, session, context, _)) = (self.messages.iter())
            .find(|(known, ..)| *known == key)
            .cloned()
        else {
            // Another browser's message, or one too old to be known.
            return;
        };
        let there = (self.sessions.get(&session))
            .is_some_and(|state| state.contexts.contains_key(&context));
        if !there {
            *self.slot.notice.lock() =
                "The document that got this message is gone. Load the page again.".to_string();
            self.slot.revision.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let text = |value: &str| Value::from(value).to_string();
        let data = match kind {
            DataKind::Text => text(data),
            // Parsed in the page, so that no key of it is taken as code.
            _ => format!("JSON.parse({})", text(data)),
        };
        let expression = format!(
            "window.dispatchEvent(new MessageEvent(\"message\", {{data: {data}, origin: {}, source: window}}))",
            text(origin)
        );
        let params = json!({"expression": expression, "contextId": context});
        self.call(Some(&session), "Runtime.evaluate", params);
    }
}
