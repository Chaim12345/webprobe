//! The messages of a project that was opened from its index (DL-6): they stay
//! in the project file, and are read from there when someone asks for one.
//!
//! A read holds SQLite's lock on the file for that one message, so a save of
//! the same file waits for none of them long; a read waits while a save
//! commits. A message is found by the hash of its bytes, so whatever happens
//! to the file, another message is never taken for it.
//!
//! The session may need a message that a save removes from the file: a deleted
//! item that is put back by Undo. The save hands it over first
//! ([`hand_over`]).

use super::{
    BodyHash, PARTS, ProjectError, db_error, decode_body, open_to_read, par_map, unpack_body,
};
use crate::project::hold::Hold;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use webprobe_support::body::{
    self, Bodies, Body, Named, Packed, Unreadable, store_all, store_slice,
};
use webprobe_support::sync::Mutex;

/// A message this long is put into the store when it is read, not into
/// memory.
const LARGE: usize = 1 << 20;
/// How much of what was read for display is remembered.
const REMEMBERED_BYTES: usize = 16 << 20;
const REMEMBERED: usize = 256;
/// Connections kept for the next read.
const IDLE: usize = 8;
/// How much one step of a search or of the check reads.
const SEARCH_BYTES: usize = 32 << 20;
const CHECK_BYTES: usize = 4 << 20;
/// How many blocks of the index one step of the check looks up.
const CHECK_BLOCKS: usize = 4;
/// The check waits until nothing was recorded or saved for this long, and
/// rests between its steps.
const QUIET: Duration = Duration::from_secs(3);
const REST: Duration = Duration::from_millis(100);

type Hash = [u8; 32];
/// A row of the `body` table.
type Row = (Hash, Packed);

/// The project file messages are read from.
pub(super) struct ProjectFile {
    path: PathBuf,
    /// Open as long as this is, so that the file can be read also after its
    /// name was given to another one.
    first: Mutex<rusqlite::Connection>,
    idle: Mutex<Vec<rusqlite::Connection>>,
    /// Files the session was saved to since, the newest last: they have what
    /// another program may have removed from this one.
    copies: Mutex<Vec<PathBuf>>,
    /// Messages that a save took out of the file.
    removed: Mutex<HashMap<Hash, (i64, i64, Body)>>,
    remembered: Mutex<Remembered>,
    /// The messages that are damaged or gone, which the user was told of.
    reported: Mutex<HashSet<Hash>>,
    /// What the index says of the items, block by block, for the check.
    records: Vec<Body>,
    /// Goes with this, which ends the check at once.
    _open: Sender<()>,
    /// Keeps another WebProbe from saving over the file meanwhile.
    _hold: Hold,
}

#[derive(Default)]
struct Remembered {
    bodies: VecDeque<(Hash, Body)>,
    bytes: usize,
}

/// What a body costs in memory.
fn in_memory(body: &Body) -> usize {
    if body.is_stored() { 0 } else { body.len() }
}

impl Remembered {
    fn add(&mut self, hash: Hash, body: Body) {
        self.bytes += in_memory(&body);
        self.bodies.push_back((hash, body));
        // The newest stays, however long it is: it is about to be shown.
        while self.bodies.len() > 1
            && (self.bytes > REMEMBERED_BYTES || self.bodies.len() > REMEMBERED)
        {
            if let Some((_, old)) = self.bodies.pop_front() {
                self.bytes -= in_memory(&old);
            }
        }
    }
}

fn open_files() -> &'static Mutex<Vec<Weak<ProjectFile>>> {
    static OPEN: Mutex<Vec<Weak<ProjectFile>>> = Mutex::new(Vec::new());
    &OPEN
}

/// `path` as it is compared with others.
pub(super) fn full(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

/// The open files that messages are read from.
fn all() -> Vec<Arc<ProjectFile>> {
    let mut open = open_files().lock();
    open.retain(|file| file.strong_count() > 0);
    open.iter().filter_map(Weak::upgrade).collect()
}

/// Those of them that are the file at `path`.
pub(super) fn readers_of(path: &Path) -> Vec<Arc<ProjectFile>> {
    let mut open = all();
    if !open.is_empty() {
        let path = full(path);
        open.retain(|file| file.path == path);
    }
    open
}

/// The session was saved to `path`.
pub(super) fn saved_to(path: &Path) {
    let path = full(path);
    for file in all() {
        if file.path != path {
            let mut copies = file.copies.lock();
            copies.retain(|copy| *copy != path);
            copies.push(path.clone());
        }
    }
}

/// Give `readers` the message `hash`, which a save is about to remove from the
/// file `conn` writes.
pub(super) fn hand_over(
    readers: &[Arc<ProjectFile>],
    conn: &rusqlite::Connection,
    hash: &Hash,
) -> Result<(), rusqlite::Error> {
    if readers.is_empty() {
        return Ok(());
    }
    if let Some(Packed {
        codec,
        raw_len,
        data,
    }) = look_up(conn, hash)?
    {
        let data = store_all(&data);
        for file in readers {
            let kept = (codec, raw_len, data.clone());
            file.removed.lock().insert(*hash, kept);
        }
    }
    Ok(())
}

fn packed_of(row: &rusqlite::Row<'_>, from: usize) -> Result<Packed, rusqlite::Error> {
    Ok(Packed {
        codec: row.get(from)?,
        raw_len: row.get(from + 1)?,
        data: row.get(from + 2)?,
    })
}

pub(super) fn look_up(conn: &rusqlite::Connection, hash: &Hash) -> Result<Option<Packed>, rusqlite::Error> {
    use rusqlite::OptionalExtension as _;
    conn.prepare_cached("SELECT codec, raw_len, data FROM body WHERE hash = ?1")?
        .query_row([hash], |row| packed_of(row, 0))
        .optional()
}

/// The rows after `after` in the order they are stored, about `bytes` of them.
pub(super) fn rows_after(
    conn: &rusqlite::Connection,
    after: &[u8],
    bytes: usize,
) -> Result<Vec<Row>, rusqlite::Error> {
    let mut all = conn.prepare_cached(
        "SELECT hash, codec, raw_len, data FROM body WHERE hash > ?1 ORDER BY hash",
    )?;
    let mut found = all.query([after])?;
    let (mut rows, mut held) = (Vec::new(), 0usize);
    while held < bytes
        && let Some(row) = found.next()?
    {
        let packed = packed_of(row, 1)?;
        let raw = usize::try_from(packed.raw_len).unwrap_or(0);
        held = held.saturating_add(raw.max(packed.data.len()));
        rows.push((row.get(0)?, packed));
    }
    Ok(rows)
}

/// A connection for short reads, with little memory of its own.
fn connect(path: &Path) -> Result<rusqlite::Connection, ProjectError> {
    let conn = open_to_read(path)?;
    // As long as a large save may need to commit.
    conn.busy_timeout(Duration::from_secs(60))
        .and_then(|()| conn.pragma_update(None, "cache_size", -512))
        .map_err(db_error(path))?;
    Ok(conn)
}

impl ProjectFile {
    /// The file at `path`, whose index says `records` of its items, and
    /// what tells the check that it was closed.
    pub(super) fn open(
        path: &Path,
        records: Vec<Body>,
        hold: Hold,
    ) -> Result<(Arc<Self>, Receiver<()>), ProjectError> {
        let (open, closed) = std::sync::mpsc::channel();
        let file = Arc::new(ProjectFile {
            path: full(path),
            first: Mutex::new(connect(path)?),
            idle: Default::default(),
            copies: Default::default(),
            removed: Default::default(),
            remembered: Default::default(),
            reported: Default::default(),
            records,
            _open: open,
            _hold: hold,
        });
        open_files().lock().push(Arc::downgrade(&file));
        Ok((file, closed))
    }

    /// Run `f` on a connection of its own.
    fn with<T>(
        &self,
        f: impl Fn(&rusqlite::Connection) -> Result<T, rusqlite::Error>,
    ) -> Result<T, ProjectError> {
        super::count_read();
        let idle = self.idle.lock().pop();
        let conn = match idle {
            Some(conn) => conn,
            None => connect(&self.path)?,
        };
        let out = f(&conn).map_err(db_error(&self.path))?;
        let mut idle = self.idle.lock();
        if idle.len() < IDLE {
            idle.push(conn);
        }
        Ok(out)
    }

    /// Where the message `hash` still is: in the file, among what a save
    /// removed from it, or in a file that was saved since.
    fn find(&self, hash: &Hash, except: Option<&Path>) -> Result<Option<Packed>, ProjectError> {
        let allowed = |path: &PathBuf| except != Some(path.as_path());
        let mut failed = None;
        if allowed(&self.path) {
            match self.with(|conn| look_up(conn, hash)) {
                Ok(Some(packed)) => return Ok(Some(packed)),
                Ok(None) => {}
                Err(e) => failed = Some(e),
            }
        }
        if let Some((codec, raw_len, data)) = self.removed.lock().get(hash).cloned() {
            let data = data.to_vec();
            return Ok(Some(Packed {
                codec,
                raw_len,
                data,
            }));
        }
        // The name may be another file's by now.
        if allowed(&self.path)
            && let Ok(Some(packed)) = look_up(&self.first.lock(), hash)
        {
            return Ok(Some(packed));
        }
        let copies = self.copies.lock().clone();
        for copy in copies.iter().rev().filter(|copy| allowed(copy)) {
            let found = connect(copy).ok().map(|conn| look_up(&conn, hash));
            if let Some(Ok(Some(packed))) = found {
                return Ok(Some(packed));
            }
        }
        failed.map_or(Ok(None), Err)
    }

    fn remembered(&self, hash: &Hash) -> Option<Body> {
        let remembered = self.remembered.lock();
        let found = remembered.bodies.iter().find(|(held, _)| held == hash);
        found.map(|(_, body)| body.clone())
    }

    fn load(&self, named: &Named) -> Result<Body, ProjectError> {
        let error = |reason| wrong(&self.path, named, reason);
        let packed = self.find(&named.hash, None)?.ok_or_else(|| error(None))?;
        let bytes = decode_body(packed, BodyHash(named.hash)).map_err(|e| error(Some(e)))?;
        Ok(if bytes.len() >= LARGE {
            store_slice(&bytes)
        } else {
            bytes.into()
        })
    }

    /// Tell the user, once for each message that is damaged or gone.
    fn report(&self, named: &Named, e: &ProjectError) -> Unreadable {
        let text = e.to_string();
        // The file may only be busy, and the message there the next time.
        let for_good = !matches!(e, ProjectError::Database { .. });
        if !for_good || self.reported.lock().insert(named.hash) {
            tell(&text);
        }
        Unreadable(text)
    }

    /// The next step of the check; false when it is done.
    fn check_some(&self, check: &mut Check) -> Result<bool, ProjectError> {
        if !check.read {
            let rows = self.with(|conn| rows_after(conn, &check.after, CHECK_BYTES))?;
            let Some((last, _)) = rows.last() else {
                check.read = true;
                return Ok(true);
            };
            check.after = last.to_vec();
            for (hash, packed) in rows {
                if let Err(reason) = decode_body(packed, BodyHash(hash)) {
                    check.damaged.insert(hash, reason);
                }
            }
            return Ok(true);
        }
        let blocks = self.records.iter().skip(check.blocks).take(CHECK_BLOCKS);
        let named: Vec<Named> = blocks
            .flat_map(|records| webprobe_session::history::messages_in(records))
            .collect();
        check.blocks += CHECK_BLOCKS;
        let missing: Vec<Named> = self.with(|conn| {
            let mut has = conn.prepare_cached("SELECT 1 FROM body WHERE hash = ?1")?;
            let mut missing = Vec::new();
            for named in &named {
                if !has.exists([named.hash])? {
                    missing.push(*named);
                }
            }
            Ok(missing)
        })?;
        for named in &named {
            if let Some(reason) = check.damaged.get(&named.hash) {
                check.found.push((*named, Some(*reason)));
            }
        }
        for named in missing {
            // Not missed when a save removed it, or when it is in another file.
            if self.find(&named.hash, None)?.is_none() {
                check.found.push((named, None));
            }
        }
        Ok(check.blocks < self.records.len())
    }

    /// The whole check at once: what it would show for each message.
    #[cfg(test)]
    pub(super) fn check(&self) -> Vec<String> {
        let mut check = Check::default();
        while self.check_some(&mut check).unwrap() {}
        (check.found.iter())
            .map(|(named, reason)| wrong(&self.path, named, *reason).to_string())
            .collect()
    }

    /// Show what the check found: the first message that is wrong, and how many
    /// there are.
    fn tell_found(&self, check: &Check) {
        let mut reported = self.reported.lock();
        let new: Vec<_> = (check.found.iter())
            .filter(|(named, _)| reported.insert(named.hash))
            .collect();
        drop(reported);
        let Some((named, reason)) = new.first() else {
            return;
        };
        let mut text = wrong(&self.path, named, *reason).to_string();
        if new.len() > 1 {
            text.push_str(&format!(" ({} more like it)", new.len() - 1));
        }
        tell(&text);
    }
}

fn tell(text: &str) {
    tracing::error!(target: "webprobe", event_code = "project.body.unreadable", error = %text, "A message of the project could not be read");
    webprobe_support::notice::toast(webprobe_support::notice::Level::Error, text);
}

/// The error for a message that is damaged for `reason`, or missing.
fn wrong(path: &Path, named: &Named, reason: Option<&'static str>) -> ProjectError {
    let (path, item) = (path.to_path_buf(), named.item);
    let part = PARTS.get(usize::from(named.part)).copied();
    let part = part.unwrap_or_default();
    match reason {
        Some(reason) => ProjectError::DamagedBody {
            path,
            item,
            part,
            reason,
        },
        None => ProjectError::MissingBody { path, item, part },
    }
}

impl Bodies for ProjectFile {
    fn read(&self, named: &Named) -> Result<Body, Unreadable> {
        if let Some(body) = self.remembered(&named.hash) {
            return Ok(body);
        }
        self.load(named).map_err(|e| self.report(named, &e))
    }

    fn read_ahead(&self, named: &Named) -> Result<Body, Unreadable> {
        if let Some(body) = self.remembered(&named.hash) {
            return Ok(body);
        }
        let body = self.load(named).map_err(|e| self.report(named, &e))?;
        self.remembered.lock().add(named.hash, body.clone());
        Ok(body)
    }

    fn packed(&self, hash: &Hash, except: &Path) -> Result<Option<Packed>, Unreadable> {
        (self.find(hash, Some(except))).map_err(|e| Unreadable(e.to_string()))
    }

    fn at_hand(&self, hash: &Hash) -> Option<Option<Body>> {
        match self.remembered(hash) {
            Some(body) => Some(Some(body)),
            None => self.reported.lock().contains(hash).then_some(None),
        }
    }

    fn matching(
        &self,
        test: &(dyn Fn(&[u8]) -> bool + Sync),
        stopped: &dyn Fn() -> bool,
    ) -> Option<HashSet<Hash>> {
        let mut matching = HashSet::new();
        let mut take = |rows: Vec<Row>| {
            // Not hashed: a damaged message is reported by who reads it, and
            // by the check.
            let found = par_map(
                rows,
                || (),
                |(), (hash, packed)| unpack_body(packed).is_ok_and(|b| test(&b)).then_some(hash),
            );
            matching.extend(found.into_iter().flatten());
        };
        let removed: Vec<Row> = (self.removed.lock().iter())
            .map(|(hash, (codec, raw_len, data))| {
                let packed = Packed {
                    codec: *codec,
                    raw_len: *raw_len,
                    data: data.to_vec(),
                };
                (*hash, packed)
            })
            .collect();
        take(removed);
        let mut after = Vec::new();
        loop {
            if stopped() {
                return None;
            }
            let rows = self
                .with(|conn| rows_after(conn, &after, SEARCH_BYTES))
                .ok()?;
            match rows.last() {
                Some((last, _)) => after = last.to_vec(),
                None => return Some(matching),
            }
            take(rows);
        }
    }
}

/// How far the check of a file is, and what it found.
#[derive(Default)]
struct Check {
    /// Every message was read, and the items are looked at.
    read: bool,
    /// The last message read.
    after: Vec<u8>,
    damaged: HashMap<Hash, &'static str>,
    /// The blocks of items looked at.
    blocks: usize,
    /// The messages that are damaged, or missing without a reason.
    found: Vec<(Named, Option<&'static str>)>,
}

/// How many saves run now, and how many were begun.
static SAVING: AtomicUsize = AtomicUsize::new(0);
static SAVES: AtomicUsize = AtomicUsize::new(0);

/// Held while a save writes a database: the check waits.
pub(super) struct Saving(());

impl Saving {
    pub(super) fn begin() -> Self {
        SAVES.fetch_add(1, Ordering::SeqCst);
        SAVING.fetch_add(1, Ordering::SeqCst);
        Saving(())
    }
}

impl Drop for Saving {
    fn drop(&mut self) {
        SAVING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Read every message of `file` once and tell the user of those that are
/// damaged or missing, which opening the project no longer finds out. One
/// thread does it, a few megabytes at a time with a rest after each, and only
/// while nothing is recorded or saved. It ends when the project is closed. It
/// takes no lock of the session's.
pub(super) fn check_in_background(file: &Arc<ProjectFile>, closed: Receiver<()>) {
    let file = Arc::downgrade(file);
    let run = move || {
        let mut check = Check::default();
        let mut seen = (0, 0);
        let mut since = Instant::now();
        // Between the steps the file is not held, so that it can be closed.
        while closed.recv_timeout(REST) == Err(RecvTimeoutError::Timeout) {
            let now = (body::writes(), SAVES.load(Ordering::SeqCst));
            if now != seen || SAVING.load(Ordering::SeqCst) > 0 {
                (seen, since) = (now, Instant::now());
            }
            if since.elapsed() < QUIET {
                continue;
            }
            let Some(file) = file.upgrade() else { return };
            match file.check_some(&mut check) {
                Ok(true) => {}
                Ok(false) => return file.tell_found(&check),
                Err(e) => {
                    tracing::warn!(target: "webprobe", event_code = "project.check.failed", error = %e, "The check of the project file ended early");
                    return file.tell_found(&check);
                }
            }
        }
    };
    if let Err(e) = webprobe_support::util::try_spawn_named("project-check", run) {
        tracing::warn!(target: "webprobe", event_code = "project.check.failed", error = %e, "No thread to check the project file on");
    }
}
