//! Extension message editors that follow the message shown (#1769).
//!
//! Burp shows an extension's editor as a tab beside Pretty, Raw and Hex. Here
//! it is Swing in the extension's own window, so the message goes there by
//! itself: selecting one in Repeater, Proxy history or Intercept hands it to
//! the editors, the pane lists the ones that handle it, and a request edited
//! there comes back when the user leaves the editor. An edit is of the text
//! the editor was given: when the text has been changed here since, the edit
//! is dropped.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

use eframe::egui;
use webprobe_core::ext_host::{MenuMessage, ProxyHooks};
use webprobe_core::net::Shared;
use webprobe_core::sync::Mutex;

/// How often a window that is open is asked for an edit. It tells one when
/// the user leaves it, and they may be on their way to Send or Forward.
const POLL: Duration = Duration::from_millis(100);
/// How often it is looked whether a window was opened.
const LOOK: Duration = Duration::from_secs(1);
/// Text being typed goes to the editors once it rests for this long.
const REST: Duration = Duration::from_millis(300);
/// Larger messages are not handed over by themselves.
const MAX_MESSAGE: usize = 8 * 1024 * 1024;
/// Edits kept for messages that are not on screen.
const MAX_EDITS: usize = 16;

/// An extension editor that handles the message shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Editor {
    extension: String,
    caption: String,
    title: String,
}

/// A request an editor changed.
struct Edit {
    /// The message it belongs to ([`Shown::target`]).
    target: String,
    /// The text it was made from.
    base: Arc<str>,
    request: Vec<u8>,
}

#[derive(Default)]
struct Found {
    /// The message `request` and `response` are about.
    seq: u64,
    request: Arc<[Editor]>,
    response: Arc<[Editor]>,
    edits: Vec<Edit>,
}

type Make = Box<dyn FnOnce(&Shared) -> Option<MenuMessage> + Send>;

enum Job {
    Message(Message),
    Raise(Editor),
}

struct Message {
    seq: u64,
    tool: &'static str,
    /// Where an edit goes; `None` for a message that cannot be changed.
    target: Option<String>,
    base: Arc<str>,
    make: Make,
}

/// What a tool shows in this frame.
pub(crate) struct Shown<'a> {
    pub tool: &'static str,
    /// Names the message.
    pub target: String,
    /// Changes when what goes with the message does, as its response.
    pub version: (usize, usize),
    /// The text of a request that can be edited.
    pub text: Option<&'a str>,
}

struct Sent {
    target: String,
    version: (usize, usize),
    text: Arc<str>,
    providers: Vec<(usize, usize)>,
}

/// The UI's side. The extensions are only called on a worker thread.
#[derive(Default)]
pub struct Follow {
    jobs: Option<Sender<Job>>,
    found: Arc<Mutex<Found>>,
    sent: Option<Sent>,
    seq: u64,
    /// The text being typed, by its hash, and since when it is that.
    typed: Option<(u64, Instant)>,
}

/// The extensions with HTTP message editors that can be shown.
fn with_editors(shared: &Shared) -> Vec<Arc<dyn ProxyHooks>> {
    let mut hooks = webprobe_core::ext_host::active_hooks(shared);
    hooks.retain(|hook| {
        hook.ui()
            .is_some_and(|ui| !ui.headless && ui.request_editors + ui.response_editors > 0)
    });
    hooks
}

/// Which extensions they are, and with how many editors: another list is a
/// reason to hand the message over again.
fn identity(hooks: &[Arc<dyn ProxyHooks>]) -> Vec<(usize, usize)> {
    let editors = |hook: &Arc<dyn ProxyHooks>| {
        hook.ui()
            .map_or(0, |ui| ui.request_editors + ui.response_editors)
    };
    (hooks.iter())
        .map(|hook| (Arc::as_ptr(hook).cast::<()>().addr(), editors(hook)))
        .collect()
}

/// The same text, however its lines end.
fn same(a: &str, b: &str) -> bool {
    a == b
        || a.bytes()
            .filter(|c| *c != b'\r')
            .eq(b.bytes().filter(|c| *c != b'\r'))
}

/// The request of an edited pane as it goes out.
pub(crate) fn request_of(text: &str) -> Vec<u8> {
    let text = text.replace("\r\n", "\n").replace('\n', "\r\n");
    webprobe_core::util::restore_binary_body(text.as_bytes())
}

/// Whether a message of this size is handed over by itself.
pub(crate) fn fits(request: usize, response: usize) -> bool {
    request + response <= MAX_MESSAGE
}

impl Follow {
    /// Call on every frame that shows a message. `make` gives it, for the
    /// worker, and is asked only when the editors do not have it yet. Returns
    /// the request an editor made of this one: the caller puts it in its pane.
    pub(crate) fn show<M>(
        &mut self,
        shared: &Arc<Shared>,
        ctx: &egui::Context,
        shown: Shown,
        make: impl FnOnce() -> M,
    ) -> Option<Vec<u8>>
    where
        M: FnOnce(&Shared) -> Option<MenuMessage> + Send + 'static,
    {
        let hooks = with_editors(shared);
        if hooks.is_empty() {
            if self.sent.take().is_some() {
                *self = Self::default();
            }
            return None;
        }
        let text = shown.text.unwrap_or_default();
        if shown.text.is_some()
            && let Some(request) = self.take_edit(&shown.target, text)
        {
            return Some(request);
        }
        let providers = identity(&hooks);
        let here = (self.sent.as_ref()).filter(|sent| sent.target == shown.target);
        if let Some(sent) = here
            && sent.version == shown.version
            && sent.providers == providers
        {
            if same(&sent.text, text) {
                self.typed = None;
                return None;
            }
            // Being typed: the editors get it when it rests.
            let hash = egui::util::hash(text);
            let since = match self.typed {
                Some((typed, since)) if typed == hash => since,
                _ => Instant::now(),
            };
            self.typed = Some((hash, since));
            if let Some(left) = REST.checked_sub(since.elapsed()) {
                ctx.request_repaint_after(left);
                return None;
            }
        }
        let another = here.is_none();
        self.typed = None;
        self.seq += 1;
        {
            let mut found = self.found.lock();
            found.seq = self.seq;
            if another {
                found.request = Arc::default();
                found.response = Arc::default();
            }
        }
        let base: Arc<str> = text.into();
        self.sent = Some(Sent {
            target: shown.target.clone(),
            version: shown.version,
            text: Arc::clone(&base),
            providers,
        });
        let job = Job::Message(Message {
            seq: self.seq,
            tool: shown.tool,
            target: shown.text.is_some().then_some(shown.target),
            base,
            make: Box::new(make()),
        });
        self.send(shared, ctx, job);
        None
    }

    /// The editors for the request of the message shown, or for its response.
    pub(crate) fn editors(&self, response: bool) -> Arc<[Editor]> {
        let found = self.found.lock();
        Arc::clone(if response {
            &found.response
        } else {
            &found.request
        })
    }

    /// Bring up the window of an editor.
    pub(crate) fn raise(&mut self, shared: &Arc<Shared>, ctx: &egui::Context, editor: Editor) {
        self.send(shared, ctx, Job::Raise(editor));
    }

    fn send(&mut self, shared: &Arc<Shared>, ctx: &egui::Context, job: Job) {
        let job = match &self.jobs {
            Some(jobs) => match jobs.send(job) {
                Ok(()) => return,
                Err(back) => back.0,
            },
            None => job,
        };
        let (jobs, rx) = channel();
        let (found, shared_bg, ctx) = (self.found.clone(), Arc::clone(shared), ctx.clone());
        let worker = move || work(&shared_bg, &ctx, &rx, &found);
        match webprobe_core::util::try_spawn_named("ext-follow", worker) {
            Ok(_) => {
                let _ = jobs.send(job);
                self.jobs = Some(jobs);
            }
            Err(e) => shared.log(&format!("No thread for the extension editors: {e}")),
        }
    }

    /// The edit that waits for this message, when the text is still the one
    /// it was made from.
    fn take_edit(&mut self, target: &str, text: &str) -> Option<Vec<u8>> {
        let edit = {
            let edits = &mut self.found.lock().edits;
            let at = edits.iter().position(|edit| edit.target == target)?;
            edits.remove(at)
        };
        if !same(&edit.base, text) {
            // The editors get the newer text, which resets them.
            self.sent = None;
            crate::feedback::toast(
                crate::feedback::Level::Warn,
                "An edit from an extension editor was not used: the request had been changed here since",
            );
            return None;
        }
        if let Some(sent) = (self.sent.as_mut()).filter(|sent| sent.target == target) {
            sent.text = String::from_utf8_lossy(&edit.request).into();
        }
        Some(edit.request)
    }
}

/// The message the editors have.
struct Current {
    message: MenuMessage,
    tool: &'static str,
    target: Option<String>,
    base: Arc<str>,
    hooks: Vec<Arc<dyn ProxyHooks>>,
    /// The extensions whose window was open at the last look.
    open: Vec<bool>,
}

fn work(shared: &Shared, ctx: &egui::Context, jobs: &Receiver<Job>, found: &Mutex<Found>) {
    let mut current: Option<Current> = None;
    loop {
        let job = match &current {
            Some(now) if now.target.is_some() => {
                let wait = if now.open.contains(&true) { POLL } else { LOOK };
                match jobs.recv_timeout(wait) {
                    Ok(job) => Some(job),
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(RecvTimeoutError::Disconnected) => return,
                }
            }
            _ => match jobs.recv() {
                Ok(job) => Some(job),
                Err(_) => return,
            },
        };
        // Of the messages that came meanwhile only the last one matters.
        let (mut message, mut raise) = (None, None);
        for job in job.into_iter().chain(jobs.try_iter()) {
            match job {
                Job::Message(new) => message = Some(new),
                Job::Raise(editor) => raise = Some(editor),
            }
        }
        let mut news = false;
        // Before another message takes its place in the editors.
        if let Some(now) = &mut current {
            news |= now.ask(found, message.is_some());
        }
        if let Some(new) = message {
            current = hand_over(shared, new, found);
            news = true;
        }
        if let (Some(editor), Some(now)) = (raise, &mut current) {
            now.raise(&editor);
        }
        if news {
            shared.wake();
            ctx.request_repaint();
        }
    }
}

fn is_open(hook: &Arc<dyn ProxyHooks>) -> bool {
    hook.ui().is_some_and(|ui| ui.visible)
}

/// Give the editors a message, and list the ones that handle it.
fn hand_over(shared: &Shared, new: Message, found: &Mutex<Found>) -> Option<Current> {
    let message = (new.make)(shared);
    let hooks = with_editors(shared);
    let (mut request, mut response) = (Vec::new(), Vec::new());
    let offered = (hooks.iter()).filter_map(|hook| {
        let tabs = hook.open_in_editors(message.as_ref()?, new.tool, None);
        Some((hook, tabs))
    });
    for (hook, tabs) in offered {
        for tab in tabs.into_iter().filter(|tab| tab.enabled) {
            let list = if tab.request {
                &mut request
            } else {
                &mut response
            };
            let editor = Editor {
                extension: hook.extension_name().to_string(),
                caption: tab.caption,
                title: tab.title,
            };
            if !list.contains(&editor) {
                list.push(editor);
            }
        }
    }
    let mut found = found.lock();
    if found.seq == new.seq {
        found.request = request.into();
        found.response = response.into();
    }
    Some(Current {
        message: message?,
        tool: new.tool,
        target: new.target,
        base: new.base,
        open: hooks.iter().map(is_open).collect(),
        hooks,
    })
}

impl Current {
    /// Ask the open windows for an edit; whether there is one. It is the `last`
    /// time when another message takes the place of this one.
    fn ask(&mut self, found: &Mutex<Found>, last: bool) -> bool {
        let Some(target) = self.target.clone() else {
            return false;
        };
        let mut any = false;
        for at in 0..self.hooks.len() {
            let hook = Arc::clone(&self.hooks[at]);
            let open = is_open(&hook);
            // Once more after it was closed.
            let was_open = std::mem::replace(&mut self.open[at], open);
            if !(open || was_open) {
                continue;
            }
            let Some(request) = hook.edited_request(last) else {
                continue;
            };
            any = true;
            let next: Arc<str> = String::from_utf8_lossy(&request).into();
            {
                let edits = &mut found.lock().edits;
                // One that still waits was made from the text the pane has.
                let waiting = edits.iter().position(|edit| edit.target == target);
                let base = waiting.map_or_else(|| Arc::clone(&self.base), |i| edits.remove(i).base);
                if edits.len() >= MAX_EDITS {
                    edits.remove(0);
                }
                edits.push(Edit {
                    target: target.clone(),
                    base,
                    request: request.clone(),
                });
            }
            self.base = next;
            self.message.request = request;
            for (_, other) in self.hooks.iter().enumerate().filter(|(i, _)| *i != at) {
                other.open_in_editors(&self.message, self.tool, None);
            }
        }
        any
    }

    fn raise(&mut self, editor: &Editor) {
        let hook = (self.hooks.iter()).find(|hook| hook.extension_name() == editor.extension);
        if let Some(hook) = hook {
            hook.open_in_editors(&self.message, self.tool, Some(&editor.title));
        }
    }
}

/// The editors as buttons beside a pane's view tabs; the one clicked. Those
/// that do not fit are in a menu.
pub(crate) fn buttons(ui: &mut egui::Ui, editors: &[Editor]) -> Option<Editor> {
    let mut picked = None;
    let mut button = |ui: &mut egui::Ui, editor: &Editor| {
        let hover = format!(
            "{}: edit in the extension's window. A change there comes back here.",
            editor.extension
        );
        if ui.button(&editor.caption).on_hover_text(hover).clicked() {
            picked = Some(editor.clone());
            return true;
        }
        false
    };
    for (at, editor) in editors.iter().enumerate() {
        let wide = 8.0 * editor.caption.chars().count() as f32 + 24.0;
        let more = if at + 1 < editors.len() { 48.0 } else { 0.0 };
        if ui.available_width() < wide + more {
            let rest = &editors[at..];
            ui.menu_button(format!("+{}", rest.len()), |ui| {
                for editor in rest {
                    if button(ui, editor) {
                        ui.close();
                    }
                }
            });
            break;
        }
        button(ui, editor);
    }
    picked
}

#[cfg(test)]
#[path = "ext_follow_tests.rs"]
mod tests;
