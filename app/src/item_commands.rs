//! Commands on history and site map items (DL-14). The messages of an item may
//! still be in the project file, and a command may be given thousands of
//! items. They are read on worker threads, and the command runs in a frame
//! after that: the window waits for no disk.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use webprobe_core::body::Body;
use webprobe_core::net::{HistEntry, Shared};

use crate::{App, feedback};
use eframe::egui;

/// How long the click itself waits: most items are read sooner, and the
/// command then runs at once.
const WAIT: Duration = Duration::from_millis(8);
/// After this the user is told what is being done.
const TELL_AFTER: Duration = Duration::from_millis(400);

type Finish = Box<dyn FnOnce(&mut App) + Send>;

/// A command whose items are being read.
struct Waiting {
    done: Receiver<Finish>,
    /// The project it was given in: its items mean nothing in another one.
    loads: u64,
    since: Instant,
    what: Option<String>,
    /// The worker stops when this is gone.
    _wanted: Arc<()>,
}

#[derive(Default)]
pub struct Commands(Vec<Waiting>);

/// Whether the command is still wanted.
pub(crate) struct Wanted(Weak<()>);

impl Wanted {
    pub(crate) fn is(&self) -> bool {
        self.0.strong_count() > 0
    }
}

/// Do `work` on a worker thread and give what it made to `run`, here when that
/// is quick and in a later frame otherwise. `what` is told to the user when it
/// takes long. When another project is opened first, `run` is not called.
pub(crate) fn after<T: Send + 'static>(
    app: &mut App,
    what: String,
    work: impl FnOnce(&Shared, &Wanted) -> T + Send + 'static,
    run: impl FnOnce(&mut App, T) + Send + 'static,
) {
    let (send, done) = channel::<Finish>();
    let wanted = Arc::new(());
    let (shared, asked) = (app.shared.clone(), Wanted(Arc::downgrade(&wanted)));
    let loads = shared.history.loads();
    let worker = move || {
        let made = work(&shared, &asked);
        // Nobody listens when the project was closed.
        let _ = send.send(Box::new(move |app| run(app, made)));
        shared.wake();
    };
    if let Err(error) = webprobe_core::util::try_spawn_named("item-command", worker) {
        let text = format!("The command could not be run: {error}");
        feedback::toast(feedback::Level::Error, text);
        return;
    }
    if let Ok(finish) = done.recv_timeout(WAIT) {
        return finish(app);
    }
    app.hist.commands.0.push(Waiting {
        done,
        loads,
        since: Instant::now(),
        what: Some(what),
        _wanted: wanted,
    });
}

/// Run `run` on `entries` once their messages are read.
pub(crate) fn with_messages(
    app: &mut App,
    entries: Vec<HistEntry>,
    run: impl FnOnce(&mut App, &[HistEntry]) + Send + 'static,
) {
    if entries.iter().flat_map(messages).all(Body::is_at_hand) {
        return run(app, &entries);
    }
    let n = entries.len();
    after(
        app,
        webprobe_core::util::plurals(format!("Reading the messages of {n} item(s)")),
        move |_, wanted| {
            read(&entries, wanted);
            entries
        },
        move |app, entries| run(app, &entries),
    );
}

/// Whether the row menu command `cmd` uses the messages of its items, and not
/// only what the table shows of them. A new command does until it is named
/// here.
pub(crate) fn reads_messages(cmd: &str) -> bool {
    !(matches!(
        cmd,
        "scope"
            | "delete"
            | "clear"
            | "notes"
            | "docs"
            | "hist_window"
            | "show_browser"
            | "req_browser"
            | "req_browser_original"
    ) || cmd.starts_with("hl_"))
}

/// Run the commands whose items have been read. Called once a frame.
pub(crate) fn run_ready(app: &mut App, ctx: &egui::Context) {
    if app.hist.commands.0.is_empty() {
        return;
    }
    let loads = app.shared.history.loads();
    let mut ready = Vec::new();
    app.hist.commands.0.retain_mut(|waiting| {
        if waiting.loads != loads {
            return false;
        }
        match waiting.done.try_recv() {
            Ok(finish) => ready.push(finish),
            Err(TryRecvError::Disconnected) => feedback::toast(
                feedback::Level::Error,
                "The command failed while it read the items",
            ),
            Err(TryRecvError::Empty) => {
                match TELL_AFTER.checked_sub(waiting.since.elapsed()) {
                    Some(left) => ctx.request_repaint_after(left),
                    None => {
                        if let Some(what) = waiting.what.take() {
                            feedback::toast(feedback::Level::Info, what);
                        }
                    }
                }
                return true;
            }
        }
        false
    });
    for finish in ready {
        finish(app);
    }
}

fn messages(e: &HistEntry) -> impl Iterator<Item = &Body> {
    [
        Some(&e.req_raw),
        e.resp_raw.as_ref(),
        e.orig_req.as_ref(),
        e.orig_resp.as_ref(),
    ]
    .into_iter()
    .flatten()
}

/// Read the messages of `entries`, on several threads when there are many. One
/// that cannot be read is empty, and the user has been told why.
fn read(entries: &[HistEntry], wanted: &Wanted) {
    if let [one] = entries {
        // Likely to be shown or used again.
        return messages(one).for_each(Body::read_ahead);
    }
    let next = AtomicUsize::new(0);
    let some = || {
        while wanted.is()
            && let Some(e) = entries.get(next.fetch_add(1, Ordering::Relaxed))
        {
            for body in messages(e) {
                let _read: &[u8] = body;
            }
        }
    };
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    std::thread::scope(|threads| {
        for _ in 1..cores.min(8).min(entries.len()) {
            threads.spawn(some);
        }
        some();
    });
}

/// Frames until no command waits.
#[cfg(test)]
pub(crate) fn settle(app: &mut App) {
    let end = Instant::now() + Duration::from_secs(20);
    while !app.hist.commands.0.is_empty() {
        assert!(Instant::now() < end, "a command is never run");
        std::thread::sleep(Duration::from_millis(2));
        run_ready(app, &egui::Context::default());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::path::Path;
    use std::thread::ThreadId;
    use webprobe_core::body::{Bodies, BodyHash, Named, Packed, Unreadable};
    use webprobe_core::sync::Mutex;

    /// A project file that gives its messages when `open` is held no longer,
    /// and notes the threads that read it.
    #[derive(Default)]
    struct File {
        open: Mutex<()>,
        readers: Mutex<HashSet<ThreadId>>,
        reads: AtomicUsize,
    }

    impl Bodies for File {
        fn read(&self, named: &Named) -> Result<Body, Unreadable> {
            self.readers.lock().insert(std::thread::current().id());
            drop(self.open.lock());
            self.reads.fetch_add(1, Ordering::Relaxed);
            let host = "Host: h.test\r\n\r\n";
            Ok(format!("GET /{} HTTP/1.1\r\n{host}", named.item)
                .into_bytes()
                .into())
        }
        fn read_ahead(&self, named: &Named) -> Result<Body, Unreadable> {
            self.read(named)
        }
        fn records(&self, _: usize) -> Result<&Body, Unreadable> {
            Err(Unreadable("no records".into()))
        }
        fn has_records(&self, _: usize) -> bool {
            false
        }
        fn packed(&self, _: &BodyHash, _: &Path) -> Result<Option<Packed>, Unreadable> {
            Ok(None)
        }
        fn at_hand(&self, _: &BodyHash) -> Option<Option<Body>> {
            None
        }
        fn matching(
            &self,
            _: &(dyn Fn(&[u8]) -> bool + Sync),
            _: &(dyn Fn() -> bool + Sync),
            _: &(dyn Fn(f64) + Sync),
        ) -> Option<HashSet<BodyHash>> {
            None
        }
    }

    fn items(file: &Arc<File>, n: u64) -> Vec<HistEntry> {
        let item = |id: u64| {
            let mut hash = [0; 32];
            hash[..8].copy_from_slice(&id.to_le_bytes());
            let named = Named {
                hash,
                item: id,
                part: 0,
            };
            HistEntry {
                id,
                host: "h.test".into(),
                port: 80,
                req_raw: Body::filed(file.clone(), named),
                ..Default::default()
            }
        };
        (1..=n).map(item).collect()
    }

    fn app() -> App {
        App::new(Shared::in_memory())
    }

    fn sent(app: &App) -> Vec<String> {
        let tabs = app.shared.repeaters.lock();
        let line = |r: &crate::net::RepTab| r.request.lines().next().map(str::to_string);
        tabs.iter().filter_map(line).collect()
    }

    #[test]
    fn a_command_on_many_items_reads_none_of_them_on_the_ui_thread() {
        let (mut app, file) = (app(), Arc::new(File::default()));
        let before = sent(&app).len();
        let closed = file.open.lock();
        let entries = items(&file, 300);
        crate::ui::history::bulk_history_command(&mut app, &entries, "repeater");
        // The click is over while the file gives nothing.
        run_ready(&mut app, &egui::Context::default());
        assert_eq!(sent(&app).len(), before);
        drop(closed);
        settle(&mut app);
        let sent = sent(&app).split_off(before);
        let lines: Vec<String> = (1..=300).map(|n| format!("GET /{n} HTTP/1.1")).collect();
        assert_eq!(sent, lines, "all of them, in the order of the table");
        assert_eq!(file.reads.load(Ordering::Relaxed), 300, "each once");
        let here = std::thread::current().id();
        assert!(!file.readers.lock().contains(&here));
    }

    #[test]
    fn a_command_that_uses_no_message_waits_for_none() {
        let (mut app, file) = (app(), Arc::new(File::default()));
        let _closed = file.open.lock();
        let entries = items(&file, 3);
        crate::ui::history::bulk_history_command(&mut app, &entries, "scope");
        assert!(app.hist.commands.0.is_empty());
        assert!((app.shared.scope.lock()).in_scope_exchange(false, "h.test", 80, "/"));
        assert_eq!(file.reads.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_command_is_dropped_when_another_project_is_opened() {
        let (mut app, file) = (app(), Arc::new(File::default()));
        let before = sent(&app).len();
        let closed = file.open.lock();
        crate::ui::history::bulk_history_command(&mut app, &items(&file, 200), "repeater");
        app.hist.commands.0[0].loads += 1;
        run_ready(&mut app, &egui::Context::default());
        assert!(app.hist.commands.0.is_empty());
        drop(closed);
        assert_eq!(sent(&app).len(), before);
    }
}
