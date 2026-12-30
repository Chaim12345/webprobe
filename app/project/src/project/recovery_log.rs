//! What was recorded since the last save, for a WebProbe that is killed or
//! crashes (#1771).
//!
//! A save writes the whole project and runs once a minute at most, or when a
//! headless run ends. In between, every change to Proxy history, WebSocket
//! history and the crawl's site map items goes to a log beside the project
//! file, `.<file name>.recovery-<number>`. One thread writes it: whoever
//! records an exchange only hands over a handle. [`super::load`] applies a
//! log it finds to what it read from the file, for every caller alike.
//!
//! A save starts a new file ([`mark`]) before it looks at the session, and
//! deletes the ones before it when it is done ([`Mark::saved`]). A change is
//! therefore always in the project, in a log, or in both; the log says what
//! the rows became, so applying it to a project that has them already
//! changes nothing.
//!
//! That holds for the end of the log, not for an old part of it alone, which
//! would undo what came after. So the files are deleted in order, up to the
//! first one that cannot be, and a save reaches the disk only when the log is
//! written up to its mark ([`Mark::written`]).
//!
//! A change is in the file within [`BOUND`] of being recorded, while the
//! machine and the disk keep up with the traffic; [`Stats`] and the event
//! log say when a write was later. The file is written without waiting for
//! the disk: it survives the end of the process, not a power cut. Issues,
//! Repeater tabs, Logger rows and settings are not in it: they are as old as
//! the last save. `docs/PROJECT-DATABASE.md` says what is lost in which case.
//!
//! The process that writes a log holds a lock on it, so a second WebProbe
//! that reads the project leaves the log alone.

use super::{ProjectData, ProjectHistory, ProjectWebsocket, ProjectWsService};
use crate::net::Shared;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Weak};
use std::time::{Duration, Instant};
use webprobe_session::follow::Change;
use webprobe_session::history::ProxyHistory;
use webprobe_session::ws_history::WsEntry;
use webprobe_support::body::Body;
use webprobe_support::hist::HistEntry;
use webprobe_support::sync::Mutex;

/// A log file starts with this, then the length and the bytes of the
/// project's id, the number of the session's first file (u64), and whether
/// the session had been saved (one byte). Records follow: the kind, the payload's length (u64) and
/// CRC-32 (u32), little-endian, and the payload.
const MAGIC: &[u8; 8] = b"WPRECOV1";
const HEAD: usize = 1 + 8 + 4;

const HISTORY: u8 = 0;
const CRAWL: u8 = 3;
const WEBSOCKET: u8 = 6;
/// Added to the list's number.
const PUT: u8 = 0;
const REMOVED: u8 = 1;
const CLEARED: u8 = 2;
/// The session was saved since the file was begun.
const SAVED: u8 = 9;

/// How long after it was recorded a change is in the log file at the
/// latest, when the machine and the disk keep up: what a killed WebProbe
/// loses (ledger task DL-4).
pub const BOUND: Duration = Duration::from_millis(100);
/// How long the writer lets changes gather before it writes them, counted
/// from the oldest: under load, one write for many exchanges.
const GATHER: Duration = Duration::from_millis(5);
/// Written at once when this much has been put together,
const WRITE_BYTES: usize = 4 << 20;
/// or when putting it together has taken this long: a row in a large batch
/// does not wait for the rows after it.
const WRITE_AFTER: Duration = Duration::from_millis(10);
/// The user is told that the log is behind once in this time at most.
const TELL_LATE: Duration = Duration::from_secs(60);

// A change waits to gather, for the write the writer is at, and for its own:
// together that takes at most half the bound, and the machine has the rest.
const _: () = assert!((GATHER.as_millis() + 2 * WRITE_AFTER.as_millis()) * 2 <= BOUND.as_millis());

/// How long the writer still lets changes gather when the oldest of them
/// was handed over at `oldest`.
fn gather_left(oldest: Instant, now: Instant) -> Duration {
    GATHER.saturating_sub(now.saturating_duration_since(oldest))
}

#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    #[error(
        "Another WebProbe has {} open. What you do here is not saved to it: use Save as to keep it",
        .0.display()
    )]
    InUse(PathBuf),
    #[error("cannot keep a recovery log for {}: {source}", .path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

/// How many rows of each list the project file holds already.
#[derive(Clone, Copy, Debug, Default)]
pub struct Known {
    pub history: usize,
    pub crawl: usize,
    pub websockets: usize,
}

impl Known {
    pub fn of(data: &ProjectData) -> Self {
        Known {
            history: data.history.len(),
            crawl: data.crawl_items.len(),
            websockets: data.websockets.len(),
        }
    }
}

enum Op {
    Rows(u8, Change<HistEntry>),
    Ws(Change<WsEntry>),
    /// The next record goes to the file with this number.
    Mark(u64),
    /// Delete the files numbered below this.
    Saved(u64),
    Stop,
}

/// What the log of a session has done so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// How often the file was written to, and how many bytes.
    pub writes: u64,
    pub bytes: u64,
    /// The longest a change waited from being recorded until it was in the
    /// file.
    pub longest_wait: Duration,
    /// How many writes held a change that had waited longer than [`BOUND`].
    pub late: u64,
}

#[derive(Default)]
struct Counts {
    writes: AtomicU64,
    bytes: AtomicU64,
    longest_wait_micros: AtomicU64,
    late: AtomicU64,
}

/// A change and when it was handed over.
struct Timed {
    at: Instant,
    /// New traffic, whose wait is counted. The rows of a session that a log
    /// is begun for, and those of a project that is opened, are many at
    /// once and were not just recorded.
    counted: bool,
    op: Op,
}

/// What waits for the writer. Rows are handles, so a slow disk costs little
/// memory.
#[derive(Default)]
struct Queue {
    ops: Mutex<Vec<Timed>>,
    ready: Condvar,
    /// The last mark the writer has come to.
    passed: Mutex<u64>,
    passing: Condvar,
    counts: Counts,
    /// The log has begun: what comes now is recorded as it happens.
    begun: AtomicBool,
}

impl Queue {
    fn push(&self, op: Op) {
        let mut ops = self.ops.lock();
        // The writer needs waking once for a batch, and at once when someone
        // waits for it.
        let wake = ops.is_empty() || matches!(op, Op::Stop | Op::Mark(_));
        let counted = self.begun.load(Ordering::Relaxed)
            && matches!(op, Op::Rows(_, Change::Put(_)) | Op::Ws(Change::Put(_)));
        let at = Instant::now();
        ops.push(Timed { at, counted, op });
        drop(ops);
        if wake {
            self.ready.notify_one();
        }
    }

    /// The changes to write next. What was recorded while the writer was
    /// busy has used up its time to gather by then, and is not kept waiting
    /// again.
    fn take(&self) -> Vec<Timed> {
        let mut ops = self.ops.lock();
        loop {
            let Some(Timed { at: since, .. }) = ops.first() else {
                ops = self.ready.wait(ops).unwrap_or_else(|p| p.into_inner());
                continue;
            };
            let left = gather_left(*since, Instant::now());
            if left.is_zero() || matches!(ops.last().map(|o| &o.op), Some(Op::Stop | Op::Mark(_))) {
                return std::mem::take(&mut *ops);
            }
            let waited = self.ready.wait_timeout(ops, left);
            ops = waited.unwrap_or_else(|p| p.into_inner()).0;
        }
    }

    fn pass(&self, number: u64) {
        *self.passed.lock() = number;
        self.passing.notify_all();
    }
}

struct Running {
    project: PathBuf,
    /// The session's project is not another WebProbe's to save over.
    _hold: super::hold::Hold,
    queue: Arc<Queue>,
    /// The number of the file records go to now.
    number: AtomicU64,
    writer: std::thread::JoinHandle<()>,
}

crate::net::tool_slot!(Log(Mutex<Option<Running>>));

fn log(shared: &Shared) -> Log {
    shared.tool_state.get_or_insert::<Log>()
}

/// The start of the log's file names, and the directory they are in.
fn names(project: &Path) -> (PathBuf, String) {
    let dir = match project.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let file = project.file_name().unwrap_or_default().to_string_lossy();
    (dir, format!(".{file}.recovery-"))
}

/// The log files beside `project`, in the order they were written.
fn files(project: &Path) -> Vec<(u64, PathBuf)> {
    let (dir, prefix) = names(project);
    let mut found: Vec<(u64, PathBuf)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let number = name.to_str()?.strip_prefix(&prefix)?.parse().ok()?;
            Some((number, entry.path()))
        })
        .collect();
    found.sort();
    found
}

/// Whether a running WebProbe writes to the log file `path`.
fn locked(path: &Path) -> bool {
    File::open(path).is_ok_and(|f| match f.try_lock() {
        Err(std::fs::TryLockError::WouldBlock) => true,
        Ok(()) => {
            // On Windows a file that is only closed gives its lock back at some
            // later time, and the next look would take it for a writer's.
            let _ = f.unlock();
            false
        }
        Err(std::fs::TryLockError::Error(_)) => false,
    })
}

/// Whether a running WebProbe writes to one of `files`.
fn in_use(files: &[(u64, PathBuf)]) -> bool {
    files.iter().any(|(_, path)| locked(path))
}

/// Whether there is something to recover for `project`, whose own file may
/// not exist yet.
pub fn exists(project: &Path) -> bool {
    let files = files(project);
    !files.is_empty() && !in_use(&files)
}

/// Whether another WebProbe, or another session of this one, keeps a log for
/// `project`: it has it open.
pub(super) fn is_open_elsewhere(project: &Path) -> bool {
    in_use(&files(project))
}

/// Keep a log for `project` from now on; a log kept for another project
/// ends. `known` rows of the session are in the project file; the ones after
/// them are logged at once.
pub fn start(shared: &Arc<Shared>, project: &Path, known: Known) -> Result<(), RecoveryError> {
    stop(shared);
    let held = super::hold::take(project);
    let hold = held.map_err(|_| RecoveryError::InUse(project.to_path_buf()))?;
    let found = files(project);
    if in_use(&found) {
        return Err(RecoveryError::InUse(project.to_path_buf()));
    }
    // After what an earlier session left, which was loaded with the project
    // and stays until a save holds it.
    let number = found.last().map_or(1, |(n, _)| n + 1);
    let queue = Arc::new(Queue::default());
    let mut writer = Writer {
        project: project.to_path_buf(),
        id: crate::ext_calls::project_id(shared),
        shared: Arc::downgrade(shared),
        queue: queue.clone(),
        first: number,
        number,
        saved: false,
        file: None,
        failed: false,
        buf: Vec::new(),
        since: None,
        last_write: Instant::now(),
        told_late: None,
    };
    let ops = queue.clone();
    let writer = webprobe_support::util::try_spawn_named("recovery-log", move || {
        while writer.write_batch(ops.take()) {}
    })
    .map_err(|source| RecoveryError::Io {
        path: project.to_path_buf(),
        source,
    })?;
    *log(shared).lock() = Some(Running {
        project: project.to_path_buf(),
        _hold: hold,
        queue: queue.clone(),
        number: AtomicU64::new(number),
        writer,
    });
    let follow = |list: u8, rows: &ProxyHistory, known: usize| {
        let queue = queue.clone();
        rows.follow(
            known,
            Some(Arc::new(move |change| queue.push(Op::Rows(list, change)))),
        );
    };
    follow(HISTORY, &shared.history, known.history);
    follow(CRAWL, &shared.crawl.items, known.crawl);
    let messages = queue.clone();
    shared.ws.history.follow(
        known.websockets,
        Some(Arc::new(move |change| messages.push(Op::Ws(change)))),
    );
    queue.begun.store(true, Ordering::Relaxed);
    Ok(())
}

/// The project a log is kept for.
pub fn project(shared: &Shared) -> Option<PathBuf> {
    log(shared).lock().as_ref().map(|l| l.project.clone())
}

/// What the log kept now has done; `None` when none is kept.
pub fn stats(shared: &Shared) -> Option<Stats> {
    let slot = log(shared);
    let running = slot.lock();
    let counts = &running.as_ref()?.queue.counts;
    Some(Stats {
        writes: counts.writes.load(Ordering::Relaxed),
        bytes: counts.bytes.load(Ordering::Relaxed),
        longest_wait: Duration::from_micros(counts.longest_wait_micros.load(Ordering::Relaxed)),
        late: counts.late.load(Ordering::Relaxed),
    })
}

/// End the log once everything so far is written, and leave its files for
/// the next load.
pub fn stop(shared: &Shared) {
    let Some(running) = log(shared).lock().take() else {
        return;
    };
    shared.history.follow(0, None);
    shared.crawl.items.follow(0, None);
    shared.ws.history.follow(0, None);
    running.queue.push(Op::Stop);
    let _ = running.writer.join();
}

/// End the log of a session that was saved whole: nothing stays beside the
/// project file.
pub fn finish(shared: &Shared) {
    let Some(project) = project(shared) else {
        return;
    };
    stop(shared);
    delete(&project, u64::MAX, &crate::ext_calls::project_id(shared));
}

/// The point a save starts from.
pub struct Mark {
    queue: Arc<Queue>,
    number: u64,
}

impl Mark {
    /// To wait for before the save replaces the project file.
    pub fn written(&self) -> Written {
        Written {
            queue: self.queue.clone(),
            number: self.number,
        }
    }

    /// The save is on disk: what was logged before it is no longer needed.
    pub fn saved(self) {
        self.queue.push(Op::Saved(self.number));
    }
}

/// The log up to a [`Mark`]. A project file newer than its log would have
/// the older part of the log put over it by the next load.
pub struct Written {
    queue: Arc<Queue>,
    number: u64,
}

impl Written {
    /// Wait until the writer has come to the mark, or has ended.
    pub fn wait(self) {
        let mut passed = self.queue.passed.lock();
        while *passed < self.number {
            let woken = self.queue.passing.wait(passed);
            passed = woken.unwrap_or_else(|p| p.into_inner());
        }
    }
}

/// Call before looking at the session for a save to `target`. `None` when no
/// log is kept for that file.
pub fn mark(shared: &Shared, target: &Path) -> Option<Mark> {
    let slot = log(shared);
    let running = slot.lock();
    let running = running.as_ref().filter(|l| l.project == target)?;
    let number = running.number.fetch_add(1, Ordering::SeqCst) + 1;
    running.queue.push(Op::Mark(number));
    Some(Mark {
        queue: running.queue.clone(),
        number,
    })
}

/// The session with the project id `id` was saved to `project` with no
/// [`Mark`], because no log was kept for that file. A log an earlier session
/// left there is deleted: left in place, the next load would put it over the
/// save.
///
/// If this session opened `project`, the log was loaded with it and the save
/// holds its rows. If it did not (a copy of the same project, saved over by
/// its path), the log's rows are lost, unread, with the file they add to
/// (#1782): the save replaced that file, and rows of the old one do not
/// belong in the new one.
pub fn saved_unlogged(shared: &Shared, project: &Path, id: &str) {
    // A log begun in the meantime may hold what the save does not.
    if self::project(shared).as_deref() != Some(project) {
        delete(project, u64::MAX, id);
    }
}

/// Give the log of `from` to the project file it is renamed to.
pub fn rename(from: &Path, to: &Path) {
    let (dir, prefix) = names(to);
    for (number, path) in files(from) {
        let _ = webprobe_support::files::replace(&path, &dir.join(format!("{prefix}{number}")));
    }
}

/// Delete the log files numbered below `end` that belong to the project
/// `id`: another project's may lie there when its file was replaced. One that
/// is being written or cannot be deleted stays, and so do the ones after it.
fn delete(project: &Path, end: u64, id: &str) {
    for (number, path) in files(project) {
        let own = || {
            let mut head = File::open(&path).map(std::io::BufReader::new).ok()?;
            read_head(&mut head).map(|head| head.id)
        };
        if number >= end {
            return;
        }
        let locked = locked(&path);
        if own().is_some_and(|found| found != id) {
            continue;
        }
        let gone = |e: std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
        if locked || !webprobe_support::files::remove(&path).map_or_else(gone, |()| true) {
            return;
        }
    }
}

struct Writer {
    project: PathBuf,
    id: String,
    shared: Weak<Shared>,
    queue: Arc<Queue>,
    /// The first number of this session, and the one written to now.
    first: u64,
    number: u64,
    /// The project file was written by this session.
    saved: bool,
    /// The number and handle of the last file written, which holds the lock.
    file: Option<(u64, File)>,
    /// Writing failed: nothing more goes to this file, whose end is torn.
    failed: bool,
    buf: Vec<u8>,
    /// Since when the oldest change in `buf` has waited.
    since: Option<Instant>,
    /// When `buf` was last written out, or the batch begun.
    last_write: Instant,
    /// When the user was last told that the log is behind.
    told_late: Option<Instant>,
}

/// However the writer ends, no save waits for it.
impl Drop for Writer {
    fn drop(&mut self) {
        self.queue.pass(u64::MAX);
    }
}

impl Writer {
    /// False when the log ends.
    fn write_batch(&mut self, ops: Vec<Timed>) -> bool {
        self.last_write = Instant::now();
        // An item changed several times in one batch is written once, as it
        // is at the end.
        let mut last = HashMap::new();
        for (i, timed) in ops.iter().enumerate() {
            if let Op::Rows(list, Change::Put(e)) = &timed.op {
                last.insert((*list, e.id), i);
            }
        }
        for (i, Timed { at, counted, op }) in ops.into_iter().enumerate() {
            // The oldest new change in what is written next.
            if counted {
                self.since.get_or_insert(at);
            }
            match op {
                Op::Rows(list, Change::Put(e)) => {
                    if last.get(&(list, e.id)) == Some(&i) {
                        self.put_row(list, &e);
                    }
                }
                Op::Rows(list, Change::Removed(ids)) => {
                    let ids: Vec<u8> = ids.iter().flat_map(|id| id.to_le_bytes()).collect();
                    record(&mut self.buf, list + REMOVED, |buf| buf.extend(ids));
                }
                Op::Rows(list, Change::Replaced(rows)) => {
                    record(&mut self.buf, list + CLEARED, |_| {});
                    rows.iter().for_each(|e| self.put_row(list, e));
                }
                Op::Ws(Change::Put(e)) => self.put_ws(&e),
                // Messages are not removed one by one.
                Op::Ws(Change::Removed(_)) => {}
                Op::Ws(Change::Replaced(rows)) => {
                    record(&mut self.buf, WEBSOCKET + CLEARED, |_| {});
                    rows.iter().for_each(|e| self.put_ws(e));
                }
                Op::Mark(number) => {
                    self.flush();
                    self.number = number;
                    self.failed = false;
                    self.queue.pass(number);
                }
                Op::Saved(number) => {
                    if self.file.as_ref().is_some_and(|(n, _)| *n < number) {
                        self.close();
                    }
                    delete(&self.project, number, &self.id);
                    self.saved = true;
                    if self.file.is_some() {
                        record(&mut self.buf, SAVED, |_| {});
                    }
                }
                Op::Stop => {
                    self.flush();
                    self.close();
                    return false;
                }
            }
        }
        self.flush();
        true
    }

    /// End the file written last. Windows gives back the lock of a file that
    /// is only closed at some later time, so it is given back here.
    fn close(&mut self) {
        if let Some((_, file)) = self.file.take() {
            let _ = file.unlock();
        }
    }

    fn put_row(&mut self, list: u8, e: &HistEntry) {
        let mut meta = ProjectHistory::from_entry(e);
        // One that cannot be read is not logged as an empty message, which a
        // recovery would put in the place of the item in the project file.
        let messages = [Some(&meta.request), meta.response.as_ref()];
        let originals = [
            meta.original_request.as_ref(),
            meta.original_response.as_ref(),
        ];
        if (messages.iter().chain(&originals).flatten()).any(|body| body.checked().is_err()) {
            return;
        }
        // The messages follow as they are, not as JSON text.
        let bodies = [
            Some(std::mem::take(&mut meta.request)),
            meta.response.take(),
            meta.original_request.take(),
            meta.original_response.take(),
        ];
        record(&mut self.buf, list + PUT, |buf| {
            put_json(buf, &meta);
            for body in &bodies {
                let len = body.as_ref().map_or(u64::MAX, |b| b.len() as u64);
                buf.extend(len.to_le_bytes());
            }
            for body in bodies.iter().flatten() {
                buf.extend_from_slice(body);
            }
        });
        self.flush_when_large();
    }

    fn put_ws(&mut self, e: &WsEntry) {
        let shared = self.shared.upgrade();
        let service = shared.filter(|_| e.socket != 0).and_then(|s| {
            let (tls, port) = s.ws.service_of(e.socket)?;
            Some(ProjectWsService {
                socket: e.socket,
                tls,
                port,
                listener: s.ws.listener_of(e.socket).unwrap_or_default(),
            })
        });
        let row = ProjectWebsocket::from_entry(e);
        record(&mut self.buf, WEBSOCKET + PUT, |buf| {
            put_json(buf, &(row, service));
        });
        self.flush_when_large();
    }

    fn flush_when_large(&mut self) {
        if self.buf.len() >= WRITE_BYTES || self.last_write.elapsed() >= WRITE_AFTER {
            self.flush();
        }
    }

    /// `buf` is in the file: count it, and say so when its oldest change
    /// waited longer than the bound.
    fn written(&mut self) {
        let waited = self.since.map_or(Duration::ZERO, |at| at.elapsed());
        let counts = &self.queue.counts;
        counts.writes.fetch_add(1, Ordering::Relaxed);
        counts
            .bytes
            .fetch_add(self.buf.len() as u64, Ordering::Relaxed);
        let micros = u64::try_from(waited.as_micros()).unwrap_or(u64::MAX);
        counts
            .longest_wait_micros
            .fetch_max(micros, Ordering::Relaxed);
        if waited <= BOUND {
            return;
        }
        counts.late.fetch_add(1, Ordering::Relaxed);
        if self.told_late.is_some_and(|at| at.elapsed() < TELL_LATE) {
            return;
        }
        self.told_late = Some(Instant::now());
        tracing::warn!(target: "webprobe", event_code = "project.recovery_log.late", waited_ms = waited.as_millis() as u64, "Recovery log is behind");
        if let Some(shared) = self.shared.upgrade() {
            shared.log(&format!(
                "The recovery log is behind: traffic took {} ms to reach it, and a crash now loses more than the last {} ms. The disk or the machine is busier than the traffic allows.",
                waited.as_millis(),
                BOUND.as_millis()
            ));
        }
    }

    fn flush(&mut self) {
        if self.buf.is_empty() {
            self.since = None;
            return;
        }
        let wrote = if self.failed {
            None
        } else {
            Some(self.write_out())
        };
        if let Some(Err(source)) = wrote {
            self.failed = true;
            let e = RecoveryError::Io {
                path: self.project.clone(),
                source,
            };
            tracing::error!(target: "webprobe", event_code = "project.recovery_log.failed", error = %e, "Recovery log could not be written");
            if let Some(shared) = self.shared.upgrade() {
                shared.log(&format!(
                    "{e}. Traffic since the last save is not safe from a crash."
                ));
            }
        } else if wrote.is_some() {
            self.written();
        }
        self.since = None;
        self.last_write = Instant::now();
        // One large exchange must not keep its memory.
        self.buf.clear();
        self.buf.shrink_to(WRITE_BYTES);
    }

    fn write_out(&mut self) -> std::io::Result<()> {
        if self.file.as_ref().is_none_or(|(n, _)| *n != self.number) {
            let (dir, prefix) = names(&self.project);
            if !dir.exists() {
                std::fs::create_dir_all(&dir)?;
            }
            let mut options = std::fs::OpenOptions::new();
            // Windows does not lock a file that is open for appending only.
            options.read(true).append(true).create_new(true);
            // Captured traffic: private, as a new project file is.
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options.open(dir.join(format!("{prefix}{}", self.number)))?;
            // Not every file system has locks; the log is of use without.
            let _ = file.try_lock();
            let id = self.id.as_bytes();
            let mut head = MAGIC.to_vec();
            head.extend((id.len() as u32).to_le_bytes());
            head.extend(id);
            head.extend(self.first.to_le_bytes());
            head.push(self.saved.into());
            file.write_all(&head)?;
            self.close();
            self.file = Some((self.number, file));
        }
        match &mut self.file {
            Some((_, file)) => file.write_all(&self.buf),
            None => Ok(()),
        }
    }
}

/// Append a record whose payload `fill` writes.
fn record(buf: &mut Vec<u8>, kind: u8, fill: impl FnOnce(&mut Vec<u8>)) {
    let head = buf.len();
    buf.push(kind);
    buf.extend([0; HEAD - 1]);
    fill(buf);
    let payload = &buf[head + HEAD..];
    let (len, crc) = (payload.len() as u64, crc(payload));
    buf[head + 1..head + 9].copy_from_slice(&len.to_le_bytes());
    buf[head + 9..head + HEAD].copy_from_slice(&crc.to_le_bytes());
}

fn crc(bytes: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    crc.sum()
}

/// `value` as JSON after its length.
fn put_json(buf: &mut Vec<u8>, value: &impl serde::Serialize) {
    let at = buf.len();
    buf.extend([0; 8]);
    // Writing plain data to memory does not fail.
    let _ = serde_json::to_writer(&mut *buf, value);
    let len = (buf.len() - at - 8) as u64;
    buf[at..at + 8].copy_from_slice(&len.to_le_bytes());
}

/// Takes the parts of a payload in turn; `None` past its end.
struct Parts<'a>(&'a [u8]);

impl<'a> Parts<'a> {
    fn bytes(&mut self, len: u64) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(usize::try_from(len).ok()?)?;
        self.0 = rest;
        Some(part)
    }

    fn number(&mut self) -> Option<u64> {
        self.bytes(8)?.try_into().ok().map(u64::from_le_bytes)
    }

    fn json<T: serde::de::DeserializeOwned>(&mut self) -> Option<T> {
        let len = self.number()?;
        serde_json::from_slice(self.bytes(len)?).ok()
    }

    fn row(&mut self) -> Option<ProjectHistory> {
        let mut row: ProjectHistory = self.json()?;
        let lens = [
            self.number()?,
            self.number()?,
            self.number()?,
            self.number()?,
        ];
        let mut body = |len: u64| -> Option<Option<Body>> {
            if len == u64::MAX {
                return Some(None);
            }
            let bytes = Body::from(self.bytes(len)?);
            Some(Some(webprobe_support::body::spill(&bytes)))
        };
        row.request = body(lens[0])?.unwrap_or_default();
        row.response = body(lens[1])?;
        row.original_request = body(lens[2])?;
        row.original_response = body(lens[3])?;
        Some(row)
    }
}

/// What a log file starts with.
struct Head {
    id: String,
    first: u64,
    saved: bool,
}

fn read_head(file: &mut impl std::io::Read) -> Option<Head> {
    let mut head = [0; MAGIC.len() + 4];
    file.read_exact(&mut head).ok()?;
    let (magic, len) = head.split_at(MAGIC.len());
    let len = u32::from_le_bytes(len.try_into().ok()?);
    let mut id = String::new();
    let read = file.take(len.into()).read_to_string(&mut id).ok()?;
    let (mut first, mut saved) = ([0; 8], [0]);
    file.read_exact(&mut first).ok()?;
    file.read_exact(&mut saved).ok()?;
    (magic == MAGIC && read == len as usize).then_some(Head {
        id,
        first: u64::from_le_bytes(first),
        saved: saved != [0],
    })
}

/// The next record; `None` at the end, and at one that is torn or damaged.
fn read_record(file: &mut std::io::BufReader<File>, payload: &mut Vec<u8>) -> Option<u8> {
    let mut head = [0; HEAD];
    file.read_exact(&mut head).ok()?;
    let len = u64::from_le_bytes(head[1..9].try_into().ok()?);
    let sum = u32::from_le_bytes(head[9..].try_into().ok()?);
    payload.clear();
    // Reads what there is: a damaged length does not reserve memory.
    let read = file.take(len).read_to_end(payload).ok()?;
    (read as u64 == len && crc(payload) == sum).then_some(head[0])
}

/// A list the log changes: rows by their id, in order.
struct Rows<T> {
    rows: Vec<Option<T>>,
    at: HashMap<u64, usize>,
    /// How many came from the project file.
    base: usize,
}

impl<T> Rows<T> {
    fn new(rows: Vec<T>, id: impl Fn(&T) -> u64) -> Self {
        Rows {
            at: rows.iter().enumerate().map(|(i, r)| (id(r), i)).collect(),
            base: rows.len(),
            rows: rows.into_iter().map(Some).collect(),
        }
    }

    fn put(&mut self, id: u64, row: T) {
        match self.at.get(&id) {
            Some(&i) => self.rows[i] = Some(row),
            None => {
                self.at.insert(id, self.rows.len());
                self.rows.push(Some(row));
            }
        }
    }

    fn remove(&mut self, id: u64) {
        if let Some(i) = self.at.remove(&id) {
            self.rows[i] = None;
        }
    }

    fn clear(&mut self) {
        *self = Rows::new(Vec::new(), |_| 0);
    }

    /// The rows, and how many of them the project file did not have.
    fn finish(self) -> (Vec<T>, usize) {
        let new = self.rows[self.base..].iter().flatten().count();
        (self.rows.into_iter().flatten().collect(), new)
    }
}

/// The history of a project the log changes: a list of items, or the rows of
/// a project opened from its index, of which only what changes is touched.
enum HistoryRows {
    Items(Rows<ProjectHistory>),
    Opened {
        rows: webprobe_session::history::Shot,
        cleared: bool,
        removed: HashSet<u64>,
        put: Rows<ProjectHistory>,
    },
}

impl HistoryRows {
    fn of(mut history: super::HistoryItems) -> Self {
        let none = || Rows::new(Vec::new(), |r: &ProjectHistory| r.id);
        match history.session.take() {
            Some(rows) => HistoryRows::Opened {
                rows,
                cleared: false,
                removed: HashSet::new(),
                put: none(),
            },
            None => HistoryRows::Items(Rows::new(history.into_iter().collect(), |r| r.id)),
        }
    }

    fn put(&mut self, row: ProjectHistory) {
        let (HistoryRows::Items(list) | HistoryRows::Opened { put: list, .. }) = self;
        list.put(row.id, row);
    }

    fn remove(&mut self, id: u64) {
        match self {
            HistoryRows::Items(list) => list.remove(id),
            HistoryRows::Opened { removed, put, .. } => {
                removed.insert(id);
                put.remove(id);
            }
        }
    }

    fn clear(&mut self) {
        match self {
            HistoryRows::Items(list) => list.clear(),
            HistoryRows::Opened { cleared, put, .. } => {
                *cleared = true;
                put.clear();
            }
        }
    }

    /// The items, and how many of them the project file did not have.
    fn finish(self) -> (super::HistoryItems, usize) {
        match self {
            HistoryRows::Items(list) => {
                let (rows, new) = list.finish();
                (rows.into(), new)
            }
            HistoryRows::Opened {
                mut rows,
                cleared,
                removed,
                put,
            } => {
                let put = put.finish().0;
                let put = put.iter().map(ProjectHistory::to_entry);
                let new = rows.catch_up(cleared, &removed, put);
                (super::HistoryItems::of_session(rows), new)
            }
        }
    }
}

/// Apply the log beside `project` to `data`, as read from the project file.
/// Says whether there was one.
pub(super) fn recover(project: &Path, mut data: ProjectData) -> (ProjectData, bool) {
    let files = files(project);
    if files.is_empty() || in_use(&files) {
        return (data, false);
    }
    let read_from = data.history.file.clone();
    let mut history = HistoryRows::of(std::mem::take(&mut data.history));
    let mut crawl = Rows::new(std::mem::take(&mut data.crawl_items), |r| r.id);
    let mut messages = Rows::new(std::mem::take(&mut data.websockets), |r| r.id);
    let mut services: HashMap<u64, ProjectWsService> = std::mem::take(&mut data.websocket_services)
        .into_iter()
        .map(|s| (s.socket, s))
        .collect();
    // Opening a project gives its WebSocket connections new numbers, so
    // until a session saves, its numbers are not those of the file: they are
    // kept apart by the session, whose number goes above them.
    let mut saved = HashSet::new();
    let mut payload = Vec::new();
    let mut applied = false;
    // The newest first: a save that ends now deletes the oldest first, and an
    // old file must not be read without the ones after it.
    let newest_first = files.iter().rev();
    let opened: Vec<File> = newest_first
        .map_while(|(_, path)| File::open(path).ok())
        .collect();
    for file in opened.into_iter().rev() {
        let mut file = std::io::BufReader::with_capacity(1 << 20, file);
        // An older project file has no id. One that has another id took the
        // place of the project the log is for.
        let Some(head) = read_head(&mut file) else {
            continue;
        };
        if data.project_id.is_empty() {
            data.project_id = head.id;
        } else if head.id != data.project_id {
            continue;
        }
        applied = true;
        if head.saved {
            saved.insert(head.first);
        }
        while let Some(kind) = read_record(&mut file, &mut payload) {
            let mut parts = Parts(&payload);
            if kind == SAVED {
                saved.insert(head.first);
                continue;
            }
            if kind >= WEBSOCKET {
                match kind - WEBSOCKET {
                    CLEARED => messages.clear(),
                    PUT => {
                        type Message = (ProjectWebsocket, Option<ProjectWsService>);
                        if let Some((mut row, service)) = parts.json::<Message>() {
                            if row.socket != 0 {
                                row.socket |= head.first << 32;
                            }
                            messages.put(row.id, row);
                            services.extend(service.map(|s| {
                                let socket = s.socket | head.first << 32;
                                (socket, ProjectWsService { socket, ..s })
                            }));
                        }
                    }
                    _ => {}
                }
                continue;
            }
            let crawled = kind >= CRAWL;
            match kind - if crawled { CRAWL } else { HISTORY } {
                CLEARED if crawled => crawl.clear(),
                CLEARED => history.clear(),
                REMOVED => {
                    while let Some(id) = parts.number() {
                        if crawled {
                            crawl.remove(id);
                        } else {
                            history.remove(id);
                        }
                    }
                }
                _ => match parts.row() {
                    Some(row) if crawled => crawl.put(row.id, row),
                    Some(row) => history.put(row),
                    None => {}
                },
            }
        }
    }
    let (items, new_history) = history.finish();
    data.history = items;
    data.history.file = read_from;
    let (rows, new_crawl) = crawl.finish();
    data.crawl_items = rows;
    let (rows, new_messages) = messages.finish();
    data.websockets = rows;
    let number = |socket: u64| {
        if saved.contains(&(socket >> 32)) {
            socket & u64::from(u32::MAX)
        } else {
            socket
        }
    };
    for row in &mut data.websockets {
        row.socket = number(row.socket);
    }
    let listeners = (services.iter())
        .map(|(socket, s)| (number(*socket), s.listener))
        .collect();
    let services = services.into_iter();
    let services = services.map(|(socket, s)| (number(socket), (s.tls, s.port)));
    data.websocket_services =
        super::ws_services_of(&services.collect(), &listeners, &data.websockets);
    data.recovered = new_history + new_crawl + new_messages;
    (data, applied)
}

/// What to tell the user about a project just loaded.
pub fn notice(data: &ProjectData) -> Option<String> {
    (data.recovered > 0).then(|| {
        webprobe_support::util::plurals(format!(
            "WebProbe ended without saving last time. {} item(s) recorded after the last save were recovered.",
            data.recovered
        ))
    })
}

#[cfg(test)]
#[path = "recovery_log_tests.rs"]
mod tests;
