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
    BodyHash, CODEC_DICTIONARY, CODEC_STORED, Inflater, PARTS, ProjectError, db_error, dict,
    open_to_read, par_map_large,
};
use crate::project::hold::Hold;
use rusqlite::types::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};
use webprobe_support::body::{
    self, Bodies, Body, Named, Packed, Unreadable, store_all, store_slice,
};
use webprobe_support::sync::{Mutex, MutexGuard};

/// A message this long is put into the store when it is read, not into
/// memory.
const LARGE: usize = 1 << 20;
/// How much of what was read for display is remembered.
const REMEMBERED_BYTES: usize = 16 << 20;
const REMEMBERED: usize = 256;
/// Connections kept for the next read.
const IDLE: usize = 8;
/// How much one step of a search or of the check reads.
const SEARCH_BYTES: usize = 4 << 20;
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
    known: Arc<Known>,
    /// Open as long as this is, so that the file can be read also after its
    /// name was given to another one.
    first: Mutex<rusqlite::Connection>,
    idle: Mutex<Vec<rusqlite::Connection>>,
    /// Messages that a save took out of the file.
    removed: Mutex<HashMap<Hash, (i64, i64, Body)>>,
    remembered: Mutex<Remembered>,
    /// The messages that are damaged or gone, which the user was told of.
    reported: Mutex<HashSet<Hash>>,
    /// The blocks of the index, whose records come after the rows.
    parts: Vec<Part>,
    /// Some records in the file were damaged and made anew from the rows: the
    /// next save writes the index again.
    rebuilt: AtomicBool,
    /// Goes with this, which ends the check at once.
    _open: Sender<()>,
    /// Keeps another WebProbe from saving over the file meanwhile.
    _hold: Hold,
}

/// What others look at or note without the file itself. Whoever has the file
/// keeps it open, and its project held, so a save of one project must not take
/// that of another even for a moment.
struct Known {
    path: PathBuf,
    /// Files the session was saved to since, the newest last: they have what
    /// another program may have removed from this one.
    copies: Mutex<Vec<PathBuf>>,
    /// How many blocks the index has, and the records of how many are in.
    parts: usize,
    loaded: AtomicUsize,
    /// Nobody goes on reading the records that are not in.
    given_up: AtomicBool,
}

impl Known {
    /// Whether the records of all items are in.
    fn is_loaded(&self) -> bool {
        self.loaded.load(Ordering::SeqCst) >= self.parts
    }
}

/// A block of the project's index.
pub(super) struct Part {
    /// Its key in the file.
    pub(super) key: i64,
    /// The place of its first item, and how many it lists.
    pub(super) start: usize,
    pub(super) rows: usize,
    /// Its records, once they are in the store.
    pub(super) records: OnceLock<Body>,
}

/// So many of the newest items have their records at once, so that what a table
/// shows first is complete.
const NEWEST: usize = 2 * webprobe_session::history::index::ROWS;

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

type Opened = (Arc<Known>, Weak<ProjectFile>);

/// The open files that messages are read from.
fn open_files() -> MutexGuard<'static, Vec<Opened>> {
    static OPEN: Mutex<Vec<Opened>> = Mutex::new(Vec::new());
    let mut open = OPEN.lock();
    open.retain(|(_, file)| file.strong_count() > 0);
    open
}

/// `path` as it is compared with others.
pub(super) fn full(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

/// Those of them that `wanted` picks. The others are not touched.
fn files_that(wanted: impl Fn(&Known) -> bool) -> Vec<Arc<ProjectFile>> {
    let open = open_files();
    let wanted = open.iter().filter(|(known, _)| wanted(known));
    wanted.filter_map(|(_, file)| file.upgrade()).collect()
}

/// Those that are the file at `path`.
pub(super) fn readers_of(path: &Path) -> Vec<Arc<ProjectFile>> {
    if open_files().is_empty() {
        return Vec::new();
    }
    let path = full(path);
    files_that(|known| known.path == path)
}

/// The session was saved to `path`.
pub(super) fn saved_to(path: &Path) {
    let path = full(path);
    for (known, _) in open_files().iter() {
        if known.path != path {
            let mut copies = known.copies.lock();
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

/// The message `hash` of the file, for whatever is done with it. One that is
/// packed with the file's dictionary is unpacked, unless it is damaged: it may
/// go into another file, which does not have that.
pub(super) fn look_up(
    conn: &rusqlite::Connection,
    hash: &Hash,
) -> Result<Option<Packed>, rusqlite::Error> {
    use rusqlite::OptionalExtension as _;
    let found = conn
        .prepare_cached("SELECT codec, raw_len, data FROM body WHERE hash = ?1")?
        .query_row([hash], |row| packed_of(row, 0))
        .optional()?;
    let found = match found {
        Some(found) if found.codec == CODEC_DICTIONARY => found,
        found => return Ok(found),
    };
    if !dict::is_known(&found.data) {
        dict::load(conn)?;
    }
    let len = usize::try_from(found.raw_len).unwrap_or(usize::MAX);
    let data = match dict::unpacked(&found.data, len) {
        Ok(bytes) if BodyHash::of(&bytes).0 == *hash => bytes,
        _ => return Ok(Some(found)),
    };
    Ok(Some(Packed {
        codec: CODEC_STORED,
        raw_len: found.raw_len,
        data,
    }))
}

/// A pass over messages of the file in the order they are stored, which is that
/// of their numbers, or of their hashes in a file of format 3.
pub(super) struct Pass {
    sql: &'static str,
    /// The key of the last message read, and the first one after the pass.
    after: Value,
    end: Value,
    /// The keys there are to go through: from, and how many.
    keys: (i64, i64),
}

impl Pass {
    /// All messages, for `n` workers to go through a part each.
    pub(super) fn over_all(
        conn: &rusqlite::Connection,
        n: usize,
    ) -> Result<Vec<Self>, rusqlite::Error> {
        let numbered = conn
            .prepare("SELECT 1 FROM pragma_table_info('body') WHERE name = 'id'")?
            .exists([])?;
        // The first two bytes of a hash, which are spread evenly, or a number.
        let all: i64 = if numbered {
            conn.query_row("SELECT coalesce(max(id), 0) + 1 FROM body", [], |r| {
                r.get(0)
            })?
        } else {
            0x1_0000
        };
        let n = n.max(1) as i64;
        let passes = (0..n).map(|part| {
            // Not all * part first: numbers may be large.
            let at = |part: i64| all / n * part + all % n * part / n;
            let (from, to) = (at(part), at(part + 1));
            let keys = (from, to - from);
            if numbered {
                Pass {
                    sql: "SELECT id, hash, codec, raw_len, data FROM body
                          WHERE id > ?1 AND id < ?2 ORDER BY id",
                    after: Value::Integer(from - 1),
                    // What a save adds meanwhile belongs to the last one.
                    end: Value::Integer(if part + 1 == n { i64::MAX } else { to }),
                    keys,
                }
            } else {
                let start = |at: i64| match u16::try_from(at) {
                    Ok(at) => at.to_be_bytes().to_vec(),
                    // After every hash.
                    Err(_) => vec![0xff; 33],
                };
                Pass {
                    sql: "SELECT hash, hash, codec, raw_len, data FROM body
                          WHERE hash > ?1 AND hash < ?2 ORDER BY hash",
                    after: Value::Blob(start(from)),
                    end: Value::Blob(start(to)),
                    keys,
                }
            }
        });
        Ok(passes.collect())
    }

    /// Give `take` the next messages (hash, codec, length and bytes) until it
    /// has enough or there are no more; false in the second case.
    fn go_on(
        &mut self,
        conn: &rusqlite::Connection,
        mut take: impl FnMut(Hash, i64, i64, &[u8]) -> ControlFlow<()>,
    ) -> Result<bool, rusqlite::Error> {
        let mut some = conn.prepare_cached(self.sql)?;
        let mut rows = some.query([&self.after, &self.end])?;
        while let Some(row) = rows.next()? {
            self.after = row.get(0)?;
            // One that is not bytes is damaged, and found by its length.
            let data = row.get_ref(4)?.as_blob().unwrap_or_default();
            if take(row.get(1)?, row.get(2)?, row.get(3)?, data).is_break() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The next messages, about `bytes` of them; none at the end.
    pub(super) fn next(
        &mut self,
        conn: &rusqlite::Connection,
        bytes: usize,
    ) -> Result<Vec<Row>, rusqlite::Error> {
        let (mut rows, mut held) = (Vec::new(), 0usize);
        self.go_on(conn, |hash, codec, raw_len, data| {
            let raw = usize::try_from(raw_len).unwrap_or(0);
            held = held.saturating_add(raw.max(data.len()));
            let data = data.to_vec();
            rows.push((
                hash,
                Packed {
                    codec,
                    raw_len,
                    data,
                },
            ));
            if held < bytes {
                ControlFlow::Continue(())
            } else {
                ControlFlow::Break(())
            }
        })?;
        Ok(rows)
    }

    /// What part of the pass is done, from 0 to 1.
    fn done(&self) -> f64 {
        let at = match &self.after {
            Value::Integer(at) => *at,
            Value::Blob(hash) => hash
                .first_chunk()
                .map_or(0, |start| u16::from_be_bytes(*start).into()),
            _ => 0,
        };
        let done = at.saturating_sub(self.keys.0) as f64 / self.keys.1.max(1) as f64;
        done.clamp(0.0, 1.0)
    }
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
    /// The file at `path`, whose index has `parts`, and what tells the check
    /// that it was closed.
    pub(super) fn open(
        path: &Path,
        parts: Vec<Part>,
        hold: Hold,
    ) -> Result<(Arc<Self>, Receiver<()>), ProjectError> {
        let (open, closed) = std::sync::mpsc::channel();
        let loaded = parts.iter().filter(|p| p.records.get().is_some()).count();
        let known = Arc::new(Known {
            path: full(path),
            copies: Default::default(),
            parts: parts.len(),
            loaded: AtomicUsize::new(loaded),
            given_up: Default::default(),
        });
        let file = Arc::new(ProjectFile {
            known: known.clone(),
            first: Mutex::new(connect(path)?),
            idle: Default::default(),
            removed: Default::default(),
            remembered: Default::default(),
            reported: Default::default(),
            parts,
            rebuilt: Default::default(),
            _open: open,
            _hold: hold,
        });
        open_files().push((known, Arc::downgrade(&file)));
        Ok((file, closed))
    }

    /// Run `f` on a connection of its own.
    fn with<T>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> Result<T, rusqlite::Error>,
    ) -> Result<T, ProjectError> {
        super::count_read();
        let idle = self.idle.lock().pop();
        let conn = match idle {
            Some(conn) => conn,
            None => connect(&self.known.path)?,
        };
        let out = f(&conn).map_err(db_error(&self.known.path))?;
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
        if allowed(&self.known.path) {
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
        if allowed(&self.known.path)
            && let Ok(Some(packed)) = look_up(&self.first.lock(), hash)
        {
            return Ok(Some(packed));
        }
        let copies = self.known.copies.lock().clone();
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

    fn message(&self, named: &Named) -> Result<Body, ProjectError> {
        let error = |reason| wrong(&self.known.path, named, reason);
        let packed = self.find(&named.hash, None)?.ok_or_else(|| error(None))?;
        let bytes =
            (Inflater::new().decode(packed, BodyHash(named.hash))).map_err(|e| error(Some(e)))?;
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

    /// The records of a part from the file, or made anew from its rows and
    /// their messages when they are damaged there.
    fn read_records(&self, part: &Part) -> Result<Body, ProjectError> {
        let stored = self.with(|conn| {
            use rusqlite::OptionalExtension as _;
            conn.prepare_cached("SELECT crc, data FROM history_texts WHERE key = ?1")?
                .query_row([part.key], |row| {
                    Ok((row.get::<_, u32>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .optional()
        })?;
        let sound = stored.filter(|(sum, bytes)| {
            super::crc(bytes) == *sum && webprobe_session::history::are_records(bytes, part.rows)
        });
        if let Some((_, bytes)) = sound {
            return Ok(store_all(&bytes));
        }
        let made = self.with(|conn| super::unindexed::records(conn, part.start, part.rows))?;
        self.rebuilt.store(true, Ordering::SeqCst);
        made.ok_or_else(|| ProjectError::Unreadable {
            reason: format!(
                "the titles and notes of {} items of {} are damaged",
                part.rows,
                self.known.path.display()
            ),
        })
    }

    /// Have all records in: a save is about to remove some from the file, or
    /// writes them to another.
    pub(super) fn load(&self) -> Result<(), ProjectError> {
        for n in 0..self.parts.len() {
            self.records(n)
                .map_err(|e| ProjectError::Unreadable { reason: e.0 })?;
        }
        Ok(())
    }

    /// Have those of the newest items in.
    pub(super) fn load_newest(&self) {
        let mut rows = 0;
        for n in (0..self.parts.len()).rev() {
            if rows >= NEWEST {
                return;
            }
            // An error is reported there, and the item says it again.
            let _ = self.records(n);
            rows += self.parts[n].rows;
        }
    }

    /// Whether the file's index has to be written again, which is asked once.
    pub(super) fn take_rebuilt(&self) -> bool {
        self.rebuilt.swap(false, Ordering::SeqCst)
    }

    /// The next step of the check; false when it is done.
    fn check_some(&self, check: &mut Check) -> Result<bool, ProjectError> {
        if !check.read {
            let pass = &mut check.pass;
            let rows = self.with(|conn| {
                if pass.is_none() {
                    *pass = Pass::over_all(conn, 1)?.pop();
                }
                pass.as_mut()
                    .map_or(Ok(Vec::new()), |pass| pass.next(conn, CHECK_BYTES))
            })?;
            if rows.is_empty() {
                check.read = true;
                return Ok(true);
            }
            let mut inflater = Inflater::new();
            for (hash, packed) in rows {
                if let Err(reason) = inflater.decode(packed, BodyHash(hash)) {
                    check.damaged.insert(hash, reason);
                }
            }
            return Ok(true);
        }
        let end = (check.blocks + CHECK_BLOCKS).min(self.parts.len());
        let named: Vec<Named> = (check.blocks..end)
            .filter_map(|n| self.records(n).ok())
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
        Ok(check.blocks < self.parts.len())
    }

    /// The whole check at once: what it would show for each message.
    #[cfg(test)]
    pub(super) fn check(&self) -> Vec<String> {
        let mut check = Check::default();
        while self.check_some(&mut check).unwrap() {}
        (check.found.iter())
            .map(|(named, reason)| wrong(&self.known.path, named, *reason).to_string())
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
        let mut text = wrong(&self.known.path, named, *reason).to_string();
        if new.len() > 1 {
            text.push_str(&format!(" ({} more like it)", new.len() - 1));
        }
        tell(&text);
    }
}

/// Tell the user that something of a project could not be read.
pub(super) fn tell(text: &str) {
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
    fn records(&self, n: usize) -> Result<&Body, Unreadable> {
        let Some(part) = self.parts.get(n) else {
            return Err(Unreadable("the project has no such block".into()));
        };
        if let Some(records) = part.records.get() {
            return Ok(records);
        }
        let records = self.read_records(part).map_err(|e| {
            // Named by the block: its items have no other name here.
            let mut name = [0; 32];
            name[..8].copy_from_slice(&part.key.to_le_bytes());
            if self.reported.lock().insert(name) {
                tell(&e.to_string());
            }
            Unreadable(e.to_string())
        })?;
        // Someone else may have read them meanwhile.
        if part.records.set(records).is_ok() {
            self.known.loaded.fetch_add(1, Ordering::SeqCst);
        }
        part.records.get().ok_or(Unreadable("not read".into()))
    }

    fn has_records(&self, n: usize) -> bool {
        (self.parts.get(n)).is_none_or(|part| part.records.get().is_some())
    }

    fn read(&self, named: &Named) -> Result<Body, Unreadable> {
        if let Some(body) = self.remembered(&named.hash) {
            return Ok(body);
        }
        self.message(named).map_err(|e| self.report(named, &e))
    }

    fn read_ahead(&self, named: &Named) -> Result<Body, Unreadable> {
        if let Some(body) = self.remembered(&named.hash) {
            return Ok(body);
        }
        let body = self.message(named).map_err(|e| self.report(named, &e))?;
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
        stopped: &(dyn Fn() -> bool + Sync),
        progress: &(dyn Fn(f64) + Sync),
    ) -> Option<HashSet<Hash>> {
        let mut inflater = Inflater::new();
        let mut matching: HashSet<Hash> = (self.removed.lock().iter())
            .filter(|(_, (codec, raw_len, data))| {
                (inflater.unpack(*codec, *raw_len, data)).is_ok_and(|bytes| test(&bytes))
            })
            .map(|(hash, _)| *hash)
            .collect();
        // Each worker reads, unpacks and tests a part of its own, and nobody waits
        // for one that only reads.
        let workers = std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(SEARCHERS);
        let passes = self.with(|conn| Pass::over_all(conn, workers)).ok()?;
        let shares: Vec<AtomicUsize> = passes.iter().map(|_| AtomicUsize::new(0)).collect();
        let search = |inflater: &mut Inflater, (n, pass): (usize, Pass)| {
            self.matching_in(pass, inflater, test, stopped, &|share| {
                shares[n].store((share * WHOLE as f64) as usize, Ordering::SeqCst);
                let sum: usize = shares.iter().map(|s| s.load(Ordering::SeqCst)).sum();
                progress(sum as f64 / (WHOLE * shares.len()) as f64);
            })
        };
        let passes = passes.into_iter().enumerate().collect();
        for found in par_map_large(passes, Inflater::new, search) {
            matching.extend(found?);
        }
        Some(matching)
    }
}

/// How many workers a search of the file has at most, each with a connection.
const SEARCHERS: usize = 8;
/// The share of a worker's part that is all of it.
const WHOLE: usize = 1 << 16;

impl ProjectFile {
    /// The hashes of the messages of `pass` that `test` accepts.
    fn matching_in(
        &self,
        mut pass: Pass,
        inflater: &mut Inflater,
        test: &(dyn Fn(&[u8]) -> bool + Sync),
        stopped: &(dyn Fn() -> bool + Sync),
        progress: &dyn Fn(f64),
    ) -> Option<Vec<Hash>> {
        let mut found = Vec::new();
        loop {
            // A few megabytes at a time, for a save to come in between.
            let mut read = 0;
            let more = self.with(|conn| {
                pass.go_on(conn, |hash, codec, raw_len, data| {
                    if stopped() {
                        return ControlFlow::Break(());
                    }
                    read += data.len();
                    // Not hashed: a damaged message is reported by who reads
                    // it, and by the check.
                    let bytes = inflater.view(codec, raw_len, data);
                    if bytes.is_ok_and(test) {
                        found.push(hash);
                    }
                    if read < SEARCH_BYTES {
                        ControlFlow::Continue(())
                    } else {
                        ControlFlow::Break(())
                    }
                })
            });
            if stopped() {
                return None;
            }
            if !more.ok()? {
                progress(1.0);
                return Some(found);
            }
            progress(pass.done());
        }
    }
}

/// How far the check of a file is, and what it found.
#[derive(Default)]
struct Check {
    /// Every message was read, and the items are looked at.
    read: bool,
    /// Where that is.
    pass: Option<Pass>,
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

/// How far the open projects are in reading the records of their items: how many
/// blocks are in, and how many there are. `None` when all are.
pub(super) fn loading() -> Option<(usize, usize)> {
    let mut sum = (0, 0);
    for (known, _) in open_files().iter() {
        if !known.is_loaded() && !known.given_up.load(Ordering::SeqCst) {
            sum = (
                sum.0 + known.loaded.load(Ordering::SeqCst),
                sum.1 + known.parts,
            );
        }
    }
    (sum.1 > 0).then_some(sum)
}

/// Read the records of all items of `file`, a block at a time, while its rows
/// are shown already. It ends when the project is closed.
pub(super) fn load_in_background(file: &Arc<ProjectFile>) {
    let parts = file.parts.len();
    if file.known.is_loaded() {
        return;
    }
    let weak = Arc::downgrade(file);
    let run = move || {
        for n in 0..parts {
            let Some(file) = weak.upgrade() else { return };
            // Reported there. The others may be readable.
            let _ = file.records(n);
        }
        if let Some(file) = weak.upgrade() {
            file.known.given_up.store(true, Ordering::SeqCst);
        }
    };
    if let Err(e) = webprobe_support::util::try_spawn_named("project-index", run) {
        // Each block is then read when it is asked for.
        file.known.given_up.store(true, Ordering::SeqCst);
        tracing::warn!(target: "webprobe", event_code = "project.index.failed", error = %e, "No thread to read the project's index on");
    }
}

/// [`load_in_background`], and wait for it.
pub(super) fn load_all() -> Result<(), ProjectError> {
    let files = files_that(|known| !known.is_loaded());
    files.iter().try_for_each(|file| file.load())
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
