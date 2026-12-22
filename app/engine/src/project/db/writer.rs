//! History written to an open database project as it is recorded (ADR 0005,
//! step 2.2), instead of in a save pass.
//!
//! [`HistoryWriter::start`] attaches a journal to a [`ProxyHistory`]: every
//! change (an item added, edited, removed) is put in a queue, and one thread
//! takes them from there and commits them in batches, the first change of a
//! batch at most [`COMMIT_EVERY`] old when its commit begins. An item's row,
//! its bodies and its place in the order are in one transaction, so a file
//! holds an item whole or not at all.
//!
//! **The recording side never waits for the disk.** It puts a handle in the
//! queue under a lock that the writer holds only to take the queue away. The
//! queue has a size it is meant to stay under ([`QUEUE_CHANGES`]); a disk that
//! cannot keep up makes it longer, which is counted ([`Stats::late`]) and
//! logged. Nothing is dropped, and it costs little: the queue holds handles to
//! rows that the history in memory holds anyway.
//!
//! **What is durable when.** The file is in WAL mode while it is open. A
//! commit is safe from the end of this process as soon as it is made. Losing
//! power can lose the last commits (they are not flushed to the disk one by
//! one) but never leaves a broken file; an explicit [`HistoryWriter::save`] is
//! flushed. [`HistoryWriter::close`] puts everything in the one file again.
//!
//! **Another writer.** Each commit leaves a new generation in the file and
//! first checks that the last one is still there. When it is not, or the file
//! is gone, the writer stops: the history in memory has everything, and the
//! next save writes the file whole, as for a project that is not open.

use super::{
    BUSY_WAIT, BodyHash, BodyWriter, FORMAT, Generation, RowHash, SAVED_SEQ, db_error, leave_wal,
    messages, meta, par_map, put_meta, row_hash, signature, sweep_bodies, take_apart, wal_of,
    written,
};
use crate::project::{ProjectData, ProjectError, ProjectHistory};
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension as _, TransactionBehavior};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Condvar, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};
use webprobe_session::history::{Change, Journal, ProxyHistory, Row};
use webprobe_support::notice::{Level, toast};
use webprobe_support::sync::Mutex;

/// How old the first change of a batch is when its commit begins. Half of
/// the 100 ms a killed process may lose; the commit has the other half.
const COMMIT_EVERY: Duration = Duration::from_millis(50);
/// This many changes are committed at once, without waiting for more.
const COMMIT_CHANGES: usize = 512;
/// The most changes one commit takes, so that a long queue becomes durable
/// step by step.
const BATCH_CHANGES: usize = 4096;
/// The length the queue is meant to stay under. A longer one is written like
/// any other, and counted.
pub const QUEUE_CHANGES: usize = 8192;
/// How long to wait after a failed commit (a full disk) before the next try.
const RETRY_EVERY: Duration = Duration::from_secs(1);
/// From this many items on, bodies are hashed and compressed on all cores;
/// for the few items of a usual batch, threads cost more than they save.
const MANY_ITEMS: usize = 256;
/// The WAL is written back into the database when it has this many pages
/// (16 MB). SQLite's own 1000 would do so every second or two under load.
const CHECKPOINT_PAGES: i64 = 4000;
/// The `meta` key that says some bodies may have no row left that names them.
/// Set with the change that did it and removed by the sweep, so a killed
/// process leaves the note to the next one.
const UNSWEPT: &str = "unswept";

/// What a writer has done so far.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    /// Changes the history reported.
    pub recorded: u64,
    /// Of those, the ones that found the queue at [`QUEUE_CHANGES`] or more.
    pub late: u64,
    /// The longest the queue has been.
    pub most_waiting: usize,
    pub commits: u64,
    /// Commits that failed and were tried again.
    pub failures: u64,
    /// The longest time from a change to the end of the commit that holds it.
    pub longest_wait: Duration,
}

enum Item {
    Change(Change),
    Request(Request),
}

struct Request {
    kind: Kind,
    reply: SyncSender<Result<(), ProjectError>>,
}

enum Kind {
    /// Commit what was recorded before this.
    Flush,
    /// The same, and the rest of the project with it.
    Save(Box<Rest>),
    /// The same, then close the file.
    Close,
}

#[derive(Default)]
struct Queue {
    items: VecDeque<Item>,
    /// How many of the items are requests.
    requests: usize,
    /// When the oldest change in the queue was recorded.
    since: Option<Instant>,
    stats: Stats,
    /// The queue was reported as too long.
    told_late: bool,
    /// Why nothing is written any more.
    stopped: Option<String>,
    /// The writer takes nothing: a disk that hangs.
    #[cfg(test)]
    paused: bool,
}

/// What the recording side, the writer thread and the handle share.
struct Inner {
    path: PathBuf,
    queue: Mutex<Queue>,
    /// Wakes the writer.
    signal: Condvar,
}

impl Journal for Inner {
    fn record(&self, change: Change) {
        let mut q = self.queue.lock();
        // The history in memory has the change, and the next save writes
        // the file whole.
        if q.stopped.is_some() {
            return;
        }
        let first = q.items.is_empty();
        q.since.get_or_insert_with(Instant::now);
        q.stats.recorded += 1;
        if q.items.len() >= QUEUE_CHANGES {
            q.stats.late += 1;
        }
        q.items.push_back(Item::Change(change));
        let waiting = q.items.len();
        q.stats.most_waiting = q.stats.most_waiting.max(waiting);
        drop(q);
        if first || waiting == COMMIT_CHANGES {
            self.signal.notify_one();
        }
    }
}

impl Inner {
    fn error(&self, reason: impl Into<String>) -> ProjectError {
        ProjectError::Recording {
            path: self.path.clone(),
            reason: reason.into(),
        }
    }

    /// Put a request behind everything recorded so far and wait for it.
    fn ask(&self, kind: Kind) -> Result<(), ProjectError> {
        let (reply, answer) = sync_channel(1);
        {
            let mut q = self.queue.lock();
            if let Some(reason) = &q.stopped {
                return Err(self.error(reason.clone()));
            }
            q.items.push_back(Item::Request(Request { kind, reply }));
            q.requests += 1;
        }
        self.signal.notify_one();
        // A writer that ends drops the requests it has not answered.
        answer.recv().unwrap_or_else(|_| {
            let reason = self.queue.lock().stopped.clone();
            Err(self.error(reason.unwrap_or_else(|| "its writer ended".into())))
        })
    }

    /// Take nothing more. The first reason given is kept.
    fn stop(&self, reason: &str) {
        let left = {
            let mut q = self.queue.lock();
            q.stopped.get_or_insert_with(|| reason.to_string());
            q.requests = 0;
            q.since = None;
            std::mem::take(&mut q.items)
        };
        // Dropped after the lock is released: these may be many rows.
        drop(left);
    }

    /// Wait until a commit is due and move what it should hold into `batch`.
    /// The request that ends the batch is returned. While commits fail
    /// (`retry_at`), only a request or that time makes one due.
    fn next(&self, batch: &mut Batch, retry_at: Option<Instant>) -> Option<Request> {
        let mut q = self.queue.lock();
        loop {
            let now = Instant::now();
            let due = if q.requests > 0 {
                Some(now)
            } else if retry_at.is_some() {
                retry_at
            } else if q.items.len() >= COMMIT_CHANGES {
                Some(now)
            } else {
                q.since.map(|since| since + COMMIT_EVERY)
            };
            #[cfg(test)]
            let due = due.filter(|_| !q.paused);
            q = match due.map(|due| due.saturating_duration_since(now)) {
                Some(left) if left.is_zero() => break,
                Some(left) => {
                    self.signal
                        .wait_timeout(q, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
                None => self.signal.wait(q).unwrap_or_else(PoisonError::into_inner),
            };
        }
        let waiting = q.items.len();
        let late = waiting > QUEUE_CHANGES && !std::mem::replace(&mut q.told_late, true);
        // Up to and with the first request.
        let mut take = waiting.min(BATCH_CHANGES);
        if q.requests > 0 {
            let is_request = |item: &Item| matches!(item, Item::Request(_));
            let at = q.items.iter().take(take).position(is_request);
            if let Some(at) = at {
                take = at + 1;
                q.requests -= 1;
            }
        }
        batch.since = batch.since.or(q.since);
        let taken = if take == waiting {
            q.since = None;
            std::mem::take(&mut q.items)
        } else {
            // What stays is at most this old.
            q.items.drain(..take).collect()
        };
        drop(q);
        if late {
            tracing::warn!(target: "webprobe", event_code = "project.record.late", waiting, "The project file is written more slowly than traffic is recorded; the rest waits in memory");
        }
        let mut request = None;
        for item in taken {
            match item {
                Item::Change(change) => batch.push(change),
                Item::Request(asked) => request = Some(asked),
            }
        }
        request
    }

    /// Everything in `batch` is in the file.
    fn committed(&self, batch: &Batch) {
        let mut q = self.queue.lock();
        q.stats.commits += 1;
        if let Some(since) = batch.since {
            q.stats.longest_wait = q.stats.longest_wait.max(since.elapsed());
        }
    }
}

/// One step of a commit.
enum Op {
    Add(Row),
    Edit(Row),
    Remove(Vec<u64>),
    Restore { rows: Vec<Row>, order: Vec<u64> },
    Replace(Vec<Row>),
}

impl Op {
    fn is_row(&self) -> bool {
        matches!(self, Op::Add(_) | Op::Edit(_))
    }
}

/// The changes of the next commit. An item that changed more than once is
/// written once, in its last form.
#[derive(Default)]
struct Batch {
    ops: Vec<Op>,
    /// Where in `ops` the row of an id is, as far back as it may be changed
    /// there: a removal in between ends that.
    at: HashMap<u64, usize>,
    /// When the oldest of the changes was recorded.
    since: Option<Instant>,
}

impl Batch {
    fn push(&mut self, change: Change) {
        let op = match change {
            Change::Added(row) => {
                self.at.entry(row.id).or_insert(self.ops.len());
                Op::Add(row)
            }
            Change::Edited(row) => {
                let known = self.at.get(&row.id).copied();
                if let Some(Op::Add(kept) | Op::Edit(kept)) =
                    known.and_then(|at| self.ops.get_mut(at))
                {
                    *kept = row;
                    return;
                }
                self.at.insert(row.id, self.ops.len());
                Op::Edit(row)
            }
            Change::Removed(ids) => {
                self.at.clear();
                Op::Remove(ids)
            }
            Change::Restored { rows, order } => {
                self.at.clear();
                Op::Restore { rows, order }
            }
            Change::Replaced(rows) => {
                // Nothing before it matters any more.
                self.at.clear();
                self.ops.clear();
                Op::Replace(rows)
            }
        };
        self.ops.push(op);
    }
}

/// Everything of a project but its history, ready to be written: worked out
/// by the thread that saves, so the writer is held up for the writing only.
struct Rest {
    document: Vec<u8>,
    sections: Vec<SectionChange>,
}

/// What is to be written of one of the lists kept in rows.
struct SectionChange {
    name: &'static str,
    /// The rows the file does not hold yet.
    new: Vec<(RowHash, Vec<u8>)>,
    order: Vec<RowHash>,
    /// How much of the start of `order` the file has already.
    kept: usize,
    /// Some rows in the file are in the list no more.
    dropped: bool,
}

impl SectionChange {
    /// `known` is the order the file has.
    fn plan<T: serde::Serialize>(
        name: &'static str,
        items: &[T],
        known: &[RowHash],
    ) -> Result<Self, ProjectError> {
        let mut held: HashSet<RowHash> = known.iter().copied().collect();
        let mut new = Vec::new();
        let mut order = Vec::with_capacity(items.len());
        for item in items {
            let row =
                serde_json::to_vec(item).map_err(|source| ProjectError::Serialize { source })?;
            let hash = row_hash(&row);
            if held.insert(hash) {
                new.push((hash, row));
            }
            order.push(hash);
        }
        let kept = if order.starts_with(known) {
            known.len()
        } else {
            0
        };
        let live: HashSet<&RowHash> = order.iter().collect();
        // Every row held is in the order, unless one of the old ones left it.
        let dropped = live.len() < held.len();
        Ok(Self {
            name,
            new,
            order,
            kept,
            dropped,
        })
    }

    fn write(&self, conn: &Connection) -> Result<(), rusqlite::Error> {
        if !self.new.is_empty() {
            let mut put = conn.prepare(
                "INSERT OR IGNORE INTO section_rows(section, hash, row) VALUES (?1, ?2, ?3)",
            )?;
            for (hash, row) in &self.new {
                put.execute(rusqlite::params![self.name, hash, row])?;
            }
        }
        if self.kept == 0 {
            conn.execute("DELETE FROM section_order WHERE section = ?1", [self.name])?;
        }
        if self.kept < self.order.len() {
            let mut put =
                conn.prepare("INSERT INTO section_order(section, seq, hash) VALUES (?1, ?2, ?3)")?;
            for (seq, hash) in self.order.iter().enumerate().skip(self.kept) {
                put.execute(rusqlite::params![self.name, seq as i64, hash])?;
            }
        }
        if self.dropped {
            conn.execute(
                "DELETE FROM section_rows WHERE section = ?1 AND hash NOT IN
                 (SELECT hash FROM section_order WHERE section = ?1)",
                [self.name],
            )?;
        }
        Ok(())
    }
}

/// Why a commit was not made.
enum Failure {
    /// It may work the next time: a full disk, a file locked by another
    /// program.
    Sql(rusqlite::Error),
    /// The file is not what this writer left, so it must not be added to.
    Stop(String),
}

impl From<rusqlite::Error> for Failure {
    fn from(e: rusqlite::Error) -> Self {
        match e.sqlite_error_code() {
            Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => {
                Failure::Stop(format!("the file is damaged ({e})"))
            }
            _ => Failure::Sql(e),
        }
    }
}

/// The hashes in a history row, without reading the item in it.
#[derive(serde::Deserialize)]
struct NamedBodies {
    request: BodyHash,
    #[serde(default)]
    response: Option<BodyHash>,
    #[serde(default)]
    original_request: Option<BodyHash>,
    #[serde(default)]
    original_response: Option<BodyHash>,
}

impl NamedBodies {
    fn read(row: &[u8]) -> Result<impl Iterator<Item = BodyHash> + use<>, Failure> {
        let named: Self = serde_json::from_slice(row)
            .map_err(|e| Failure::Stop(format!("a history row cannot be read ({e})")))?;
        let all = [
            Some(named.request),
            named.response,
            named.original_request,
            named.original_response,
        ];
        Ok(all.into_iter().flatten())
    }
}

/// Which file a path leads to, to see that it is still the one that is open.
fn identity(path: &Path) -> Option<(u64, u64)> {
    let found = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Some((found.dev(), found.ino()))
    }
    // Windows does not let an open database be moved or deleted.
    #[cfg(not(unix))]
    {
        Some((0, u64::from(found.is_file())))
    }
}

/// Write `rows`: those marked true are new, and go at the end of the order
/// when `next_seq` is given. True when a row that was there named a body it
/// names no more.
fn put_rows(
    conn: &Connection,
    rows: &[(&Row, bool)],
    mut next_seq: Option<&mut i64>,
) -> Result<bool, Failure> {
    let entries: Vec<ProjectHistory> = rows
        .iter()
        .map(|(row, _)| ProjectHistory::from_entry(row))
        .collect();
    let mut bodies = BodyWriter::new(conn)?;
    if entries.len() >= MANY_ITEMS {
        bodies.add_all(entries.iter().flat_map(messages).collect())?;
    }
    let mut add = conn.prepare("INSERT INTO history(key, row) VALUES (?1, ?2)")?;
    let mut place = conn.prepare("INSERT INTO history_order(seq, key) VALUES (?1, ?2)")?;
    let mut old = conn.prepare("SELECT row FROM history WHERE key = ?1")?;
    let mut change = conn.prepare("UPDATE history SET row = ?2 WHERE key = ?1")?;
    let mut unnamed = false;
    for (entry, (_, new)) in entries.iter().zip(rows) {
        let key = entry.id.cast_signed();
        let stored = bodies.row(entry)?;
        let row = serde_json::to_vec(&stored)
            .map_err(|e| Failure::Stop(format!("item {key} cannot be written ({e})")))?;
        if *new {
            add.execute(rusqlite::params![key, row]).map_err(|e| {
                if e.sqlite_error_code() == Some(ErrorCode::ConstraintViolation) {
                    Failure::Stop(format!("two history items have the number {key}"))
                } else {
                    e.into()
                }
            })?;
            if let Some(seq) = next_seq.as_deref_mut() {
                place.execute([*seq, key])?;
                *seq += 1;
            }
        } else {
            let before: Option<Vec<u8>> = old.query_row([key], |r| r.get(0)).optional()?;
            let Some(before) = before else {
                return Err(Failure::Stop(format!("the file has no history item {key}")));
            };
            let now = stored.hashes();
            unnamed |= NamedBodies::read(&before)?.any(|hash| !now.contains(&Some(hash)));
            change.execute(rusqlite::params![key, row])?;
        }
    }
    Ok(unnamed)
}

/// The order of each list kept in rows, by its name.
type Orders = HashMap<String, Vec<RowHash>>;

/// The open database, as the writer thread holds it.
struct ProjectFile {
    conn: Connection,
    path: PathBuf,
    identity: Option<(u64, u64)>,
    /// The generation this writer left in the file.
    generation: Generation,
    /// The place of the next item in the order.
    next_seq: i64,
    /// Some bodies may have no row that names them; see [`UNSWEPT`].
    unswept: bool,
}

impl ProjectFile {
    /// Open the database at `path` to record into it; None when it is not
    /// in the state `generation` names, or in an older format.
    fn open(path: &Path, generation: &Generation) -> Result<Option<Self>, ProjectError> {
        let err = db_error(path);
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags).map_err(&err)?;
        conn.busy_timeout(BUSY_WAIT).map_err(&err)?;
        if meta(&conn, "format").as_deref() != Some(FORMAT.as_bytes())
            || Generation::read(&conn).as_ref() != Some(generation)
        {
            return Ok(None);
        }
        let next_seq = conn
            .query_row(
                "SELECT coalesce(max(seq) + 1, 0) FROM history_order",
                [],
                |r| r.get(0),
            )
            .map_err(&err)?;
        let mode: String = conn
            .pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))
            .map_err(&err)?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(ProjectError::Recording {
                path: path.to_path_buf(),
                reason: "the file system it is on does not support this".into(),
            });
        }
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(&err)?;
        conn.pragma_update(None, "wal_autocheckpoint", CHECKPOINT_PAGES)
            .map_err(&err)?;
        // A long commit (a project load) does not leave a long WAL behind.
        conn.pragma_update(None, "journal_size_limit", 64i64 << 20)
            .map_err(&err)?;
        Ok(Some(Self {
            identity: identity(path),
            unswept: meta(&conn, UNSWEPT).is_some(),
            conn,
            path: path.to_path_buf(),
            generation: generation.clone(),
            next_seq,
        }))
    }

    /// The order of every list kept in rows, as the file has it.
    fn sections(&self) -> Result<Orders, rusqlite::Error> {
        let mut all = self
            .conn
            .prepare("SELECT section, hash FROM section_order ORDER BY section, seq")?;
        let mut found = all.query([])?;
        let mut out = Orders::new();
        while let Some(row) = found.next()? {
            let section: String = row.get(0)?;
            out.entry(section).or_default().push(row.get(1)?);
        }
        Ok(out)
    }

    /// One transaction, on a file that is still as this writer left it.
    /// `flushed`: it is on the disk itself when this returns.
    fn transaction(
        &mut self,
        flushed: bool,
        write: impl FnOnce(&Connection) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        if identity(&self.path) != self.identity {
            return Err(Failure::Stop(
                "the project file was moved or deleted".into(),
            ));
        }
        if flushed {
            self.conn.pragma_update(None, "synchronous", "FULL")?;
        }
        let done = self.transact(write);
        if flushed {
            self.conn.pragma_update(None, "synchronous", "NORMAL")?;
        }
        done
    }

    fn transact(
        &mut self,
        write: impl FnOnce(&Connection) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        // Rolled back when it is dropped without a commit.
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let found: Option<Vec<u8>> = tx
            .query_row("SELECT value FROM meta WHERE key = 'generation'", [], |r| {
                r.get(0)
            })
            .optional()?;
        if found.as_deref() != Some(self.generation.0.as_bytes()) {
            return Err(Failure::Stop(
                "another program wrote the project file".into(),
            ));
        }
        let conn: &Connection = &tx;
        write(conn)?;
        let generation = Generation::new();
        put_meta(&tx, "generation", generation.0.as_bytes())?;
        tx.commit()?;
        self.generation = generation;
        Ok(())
    }

    /// Write `batch`, and the rest of the project when it is being saved.
    fn commit(&mut self, batch: &Batch, rest: Option<&Rest>) -> Result<(), Failure> {
        // Kept only when the transaction is.
        let mut next_seq = self.next_seq;
        let mut unswept = self.unswept;
        let noted = self.unswept;
        self.transaction(rest.is_some(), |conn| {
            for ops in batch.ops.chunk_by(|a, b| a.is_row() && b.is_row()) {
                match &ops[0] {
                    Op::Add(_) | Op::Edit(_) => {
                        let rows: Vec<(&Row, bool)> = ops
                            .iter()
                            .filter_map(|op| match op {
                                Op::Add(row) => Some((row, true)),
                                Op::Edit(row) => Some((row, false)),
                                _ => None,
                            })
                            .collect();
                        unswept |= put_rows(conn, &rows, Some(&mut next_seq))?;
                    }
                    Op::Remove(ids) => {
                        let mut remove = conn.prepare("DELETE FROM history WHERE key = ?1")?;
                        for id in ids {
                            remove.execute([id.cast_signed()])?;
                        }
                        conn.execute(
                            "DELETE FROM history_order WHERE key NOT IN (SELECT key FROM history)",
                            [],
                        )?;
                        unswept = true;
                    }
                    Op::Restore { rows, order } => {
                        let rows: Vec<(&Row, bool)> = rows.iter().map(|row| (row, true)).collect();
                        put_rows(conn, &rows, None)?;
                        // The places are given out again.
                        conn.execute("DELETE FROM meta WHERE key = ?1", [SAVED_SEQ])?;
                        conn.execute("DELETE FROM history_order", [])?;
                        let mut place =
                            conn.prepare("INSERT INTO history_order(seq, key) VALUES (?1, ?2)")?;
                        next_seq = 0;
                        for id in order {
                            place.execute([next_seq, id.cast_signed()])?;
                            next_seq += 1;
                        }
                    }
                    Op::Replace(rows) => {
                        conn.execute_batch(
                            "DELETE FROM history; DELETE FROM history_order; DELETE FROM body;",
                        )?;
                        conn.execute("DELETE FROM meta WHERE key = ?1", [SAVED_SEQ])?;
                        next_seq = 0;
                        let rows: Vec<(&Row, bool)> = rows.iter().map(|row| (row, true)).collect();
                        put_rows(conn, &rows, Some(&mut next_seq))?;
                    }
                }
            }
            if unswept && !noted {
                put_meta(conn, UNSWEPT, b"1")?;
            }
            if let Some(rest) = rest {
                for section in &rest.sections {
                    section.write(conn)?;
                }
                put_meta(conn, "document", &rest.document)?;
                put_meta(conn, SAVED_SEQ, next_seq.to_string().as_bytes())?;
            }
            Ok(())
        })?;
        self.next_seq = next_seq;
        self.unswept = unswept;
        Ok(())
    }

    /// Remove the bodies that no row names. It reads every row, so it is
    /// done when the file is closed and not after each removal.
    fn sweep(&mut self) -> Result<(), Failure> {
        self.transaction(false, |conn| {
            let mut live: HashSet<BodyHash> = HashSet::new();
            {
                let mut all = conn.prepare("SELECT row FROM history")?;
                let mut found = all.query([])?;
                while let Some(row) = found.next()? {
                    let row: Vec<u8> = row.get(0)?;
                    live.extend(NamedBodies::read(&row)?);
                }
            }
            sweep_bodies(conn, &live)?;
            conn.execute("DELETE FROM meta WHERE key = ?1", [UNSWEPT])?;
            Ok(())
        })
    }

    /// Make it one file again and close it. When it cannot be, because another
    /// program has it open, everything committed is in the file and its
    /// `-wal` together; the last program to close it joins them.
    fn close(mut self) {
        if self.unswept && self.sweep().is_err() {
            // The note stays in the file, for the next time.
            tracing::warn!(target: "webprobe", event_code = "project.sweep.failed", "Message bodies that no history item uses were left in the project file");
        }
        let _ = leave_wal(&self.conn);
        let _ = self.conn.close();
        if wal_of(&self.path).is_some_and(|wal| wal.exists()) {
            tracing::warn!(target: "webprobe", event_code = "project.wal.left", "Another program has the project file open: its last changes are in the -wal file beside it, and the two must be kept together until it is opened again");
        }
    }
}

type Recorded = Mutex<HashMap<PathBuf, Weak<Inner>>>;

/// The files this process records into, by [`file_key`].
fn recorded() -> &'static Recorded {
    static RECORDED: OnceLock<Recorded> = OnceLock::new();
    RECORDED.get_or_init(Default::default)
}

/// One name for a file, however its path is written; also when the file is
/// gone.
fn file_key(path: &Path) -> PathBuf {
    if let Ok(real) = path.canonicalize() {
        return real;
    }
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    match (
        dir.unwrap_or(Path::new(".")).canonicalize(),
        path.file_name(),
    ) {
        (Ok(dir), Some(name)) => dir.join(name),
        _ => path.to_path_buf(),
    }
}

fn recorded_at(path: &Path) -> Option<Arc<Inner>> {
    if recorded().lock().is_empty() {
        return None;
    }
    let key = file_key(path);
    recorded().lock().get(&key).and_then(Weak::upgrade)
}

/// Whether this process records into the file at `path`.
pub fn is_recorded(path: &Path) -> bool {
    recorded_at(path).is_some()
}

/// Commit what is recorded so far, if this process records into the file at
/// `path`: for a reader of the file.
pub(super) fn flush_recording(path: &Path) {
    if let Some(inner) = recorded_at(path) {
        // A failure was reported by the writer; the file is read as it is.
        let _ = inner.ask(Kind::Flush);
    }
}

/// Close the file at `path` if this process records into it.
pub(super) fn end_recording(path: &Path) {
    if let Some(inner) = recorded_at(path) {
        tracing::warn!(target: "webprobe", event_code = "project.record.ended", "The project file is saved whole; its history is no longer written as it is recorded");
        let _ = inner.ask(Kind::Close);
    }
}

/// When the writer thread ends, also by a panic, nobody waits for it and the
/// file is not listed as recorded into.
struct Ended(Arc<Inner>);

impl Drop for Ended {
    fn drop(&mut self) {
        self.0.stop("its writer ended");
        recorded()
            .lock()
            .retain(|_, other| !std::ptr::eq(other.as_ptr(), Arc::as_ptr(&self.0)));
    }
}

/// The writer thread.
fn run(ended: Ended, file: ProjectFile) {
    let inner = ended.0.clone();
    // Dropped before `ended` in a panic: the file is closed by then.
    let mut file = file;
    let mut batch = Batch::default();
    let mut retry_at = None;
    loop {
        let (kind, reply) = match inner.next(&mut batch, retry_at) {
            Some(Request { kind, reply }) => (Some(kind), Some(reply)),
            None => (None, None),
        };
        let rest = match &kind {
            Some(Kind::Save(rest)) => Some(&**rest),
            _ => None,
        };
        let closing = matches!(kind, Some(Kind::Close));
        let done = if batch.ops.is_empty() && rest.is_none() {
            Ok(())
        } else {
            file.commit(&batch, rest).map(|()| inner.committed(&batch))
        };
        let (answer, over) = match done {
            Ok(()) => {
                batch = Batch::default();
                if retry_at.take().is_some() {
                    toast(
                        Level::Info,
                        "The project file is written again; nothing was lost",
                    );
                }
                (Ok(()), closing)
            }
            Err(Failure::Stop(reason)) => {
                inner.stop(&reason);
                let error = inner.error(reason);
                tracing::warn!(target: "webprobe", event_code = "project.record.stopped", "History is no longer written to the project file as it is recorded");
                toast(
                    Level::Warn,
                    format!("{error}. The history is in memory; save the project to write it."),
                );
                (Err(error), true)
            }
            Err(Failure::Sql(source)) => {
                inner.queue.lock().stats.failures += 1;
                let error = ProjectError::Database {
                    path: inner.path.clone(),
                    source,
                };
                // A save alone is the caller's to try again.
                let waiting = !batch.ops.is_empty();
                if waiting && retry_at.is_none() && !closing {
                    tracing::warn!(target: "webprobe", event_code = "project.record.failed", "The project file could not be written; trying again every second");
                    toast(
                        Level::Warn,
                        format!("{error}. New history waits in memory and is tried again."),
                    );
                }
                retry_at = waiting.then(|| Instant::now() + RETRY_EVERY);
                (Err(error), closing)
            }
        };
        if over {
            inner.stop("it was closed");
            file.close();
            // Not listed any more when the caller goes on: it may save the
            // file whole next.
            drop(ended);
            if let Some(reply) = reply {
                let _ = reply.send(answer);
            }
            return;
        }
        if let Some(reply) = reply {
            let _ = reply.send(answer);
        }
    }
}

/// What a file is known to hold: the items that were read from it (or
/// written to it), and the generation it had then.
pub struct Known<'a> {
    pub generation: &'a Generation,
    pub history: &'a [ProjectHistory],
}

/// The changes that make `known` into `now`, when they are only edits and
/// additions at the end.
fn difference(known: &[ProjectHistory], now: &[ProjectHistory], rows: &[Row]) -> Option<Batch> {
    if known.len() > now.len() || known.iter().zip(now).any(|(a, b)| a.id != b.id) {
        return None;
    }
    let edited = par_map(
        known.iter().zip(now).collect(),
        || (),
        |(), (a, b)| signature(a) != signature(b),
    );
    let mut batch = Batch::default();
    for (row, _) in rows.iter().zip(edited).filter(|(_, edited)| *edited) {
        batch.push(Change::Edited(row.clone()));
    }
    for row in &rows[known.len()..] {
        batch.push(Change::Added(row.clone()));
    }
    Some(batch)
}

/// Writes a history to the database project it belongs to, as it changes.
/// Dropping it closes the file as [`Self::close`] does.
pub struct HistoryWriter {
    inner: Arc<Inner>,
    /// The order of every list kept in rows, as last written. Held through a
    /// save, so two saves do not mix.
    saved: Mutex<Orders>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl HistoryWriter {
    /// Record `history` into the database at `path`.
    ///
    /// A file that is still what `known` says is continued: only items that
    /// differ from `known.history` are written. Any other (a new file, an
    /// older format, one that was written since) is first saved whole, the
    /// rest of the project as `rest` gives it. Both take time that grows
    /// with the history, so this is not for the UI thread.
    pub fn start(
        history: &ProxyHistory,
        path: &Path,
        known: Option<Known<'_>>,
        rest: impl FnOnce() -> ProjectData,
    ) -> Result<Self, ProjectError> {
        let inner = Arc::new(Inner {
            path: path.to_path_buf(),
            queue: Mutex::default(),
            signal: Condvar::new(),
        });
        if is_recorded(path) {
            return Err(inner.error("it is recorded into already"));
        }
        // What is recorded from here on waits in the queue.
        let Some(rows) = history.attach(inner.clone()) else {
            return Err(inner.error("the history is recorded into another file"));
        };
        let begun = Self::begin(&inner, &rows, known, rest);
        if begun.is_err() {
            history.detach();
        }
        let (file, saved) = begun?;
        recorded()
            .lock()
            .insert(file_key(path), Arc::downgrade(&inner));
        let ended = Ended(inner.clone());
        let thread = webprobe_support::util::spawn_contained("history-writer", move || {
            run(ended, file);
        });
        Ok(Self {
            inner,
            saved: Mutex::new(saved),
            thread: Some(thread),
        })
    }

    /// Bring the file to the state of `rows` and leave it open.
    fn begin(
        inner: &Inner,
        rows: &[Row],
        known: Option<Known<'_>>,
        rest: impl FnOnce() -> ProjectData,
    ) -> Result<(ProjectFile, Orders), ProjectError> {
        let path = &inner.path;
        let now: Vec<ProjectHistory> = rows
            .iter()
            .map(|row| ProjectHistory::from_entry(row))
            .collect();
        let mut seen = HashSet::with_capacity(now.len());
        if !now.iter().all(|item| seen.insert(item.id)) {
            return Err(inner.error("two history items have the same number"));
        }
        drop(seen);
        // What an earlier save remembers of the file is not kept up to date
        // from here on.
        let forget = || written().lock().remove(path);
        if let Some(known) = known
            && path.exists()
            && let Some(batch) = difference(known.history, &now, rows)
            && let Some(file) = ProjectFile::open(path, known.generation)?
        {
            match Self::first_commit(inner, file, &batch)? {
                Some(begun) => {
                    forget();
                    return Ok(begun);
                }
                // Written by someone else a moment ago.
                None => {
                    tracing::info!(target: "webprobe", event_code = "project.record.whole", "The project file changed since it was read; saving it whole")
                }
            }
        }
        let mut whole = rest();
        whole.history = now;
        super::save(path, &whole, false)?;
        let generation = forget().map(|written| Generation(written.generation));
        let changed = || inner.error("another program wrote the project file");
        let file = ProjectFile::open(path, &generation.ok_or_else(changed)?)?;
        Self::first_commit(inner, file.ok_or_else(changed)?, &Batch::default())?.ok_or_else(changed)
    }

    /// The first commit is made even when it holds nothing: it leaves a new
    /// generation, which tells a process that remembers the file as it was
    /// that it has a writer now. None when the file is not as it was opened.
    fn first_commit(
        inner: &Inner,
        mut file: ProjectFile,
        batch: &Batch,
    ) -> Result<Option<(ProjectFile, Orders)>, ProjectError> {
        let err = db_error(&inner.path);
        let begun = match file.commit(batch, None) {
            Ok(()) => file.sections().map_err(&err).map(Some),
            Err(Failure::Stop(_)) => Ok(None),
            Err(Failure::Sql(e)) => Err(err(e)),
        };
        match begun {
            Ok(Some(sections)) => Ok(Some((file, sections))),
            other => {
                file.close();
                other.map(|_| None)
            }
        }
    }

    /// The file, as it was named to [`Self::start`].
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Whether the file at `path` is the one written to.
    pub fn is_at(&self, path: &Path) -> bool {
        file_key(path) == file_key(&self.inner.path)
    }

    /// Whether the writer has given up, so that the file must be saved whole.
    pub fn is_stopped(&self) -> bool {
        self.inner.queue.lock().stopped.is_some()
    }

    pub fn stats(&self) -> Stats {
        self.inner.queue.lock().stats
    }

    /// Return when everything recorded before this is committed.
    pub fn flush(&self) -> Result<(), ProjectError> {
        self.inner.ask(Kind::Flush)
    }

    /// Save the project: commit the history recorded so far together with
    /// `rest`, everything else of the project, whose `history` is not looked
    /// at. What it costs does not depend on how long the history is. An error
    /// leaves the last save of the rest in the file.
    pub fn save(&self, rest: &ProjectData) -> Result<(), ProjectError> {
        let parts = take_apart(rest)?;
        let mut saved = self.saved.lock();
        let mut sections = Vec::new();
        macro_rules! plan_section {
            ($f:ident) => {
                let name = stringify!($f);
                let known = saved.get(name).map(Vec::as_slice).unwrap_or_default();
                sections.push(SectionChange::plan(name, &parts.sections.$f, known)?);
            };
        }
        for_each_section!(plan_section);
        let orders: Vec<(String, Vec<RowHash>)> = sections
            .iter()
            .map(|s| (s.name.to_string(), s.order.clone()))
            .collect();
        self.inner.ask(Kind::Save(Box::new(Rest {
            document: parts.document,
            sections,
        })))?;
        saved.extend(orders);
        Ok(())
    }

    /// Commit what was recorded and close the file, which is one file again.
    /// Detach the history first ([`ProxyHistory::detach`]): what is recorded
    /// after this is in memory only.
    pub fn close(mut self) -> Result<(), ProjectError> {
        self.end()
    }

    fn end(&mut self) -> Result<(), ProjectError> {
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        let closed = self.inner.ask(Kind::Close);
        let _ = thread.join();
        closed
    }

    /// Make the writer take nothing from the queue, as if the disk hung.
    #[cfg(test)]
    fn pause(&self, paused: bool) {
        self.inner.queue.lock().paused = paused;
        self.inner.signal.notify_one();
    }
}

impl Drop for HistoryWriter {
    fn drop(&mut self) {
        let _ = self.end();
    }
}

#[cfg(test)]
mod tests;
